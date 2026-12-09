//! Durable remote-router ownership and the fail-closed remote lease gate.
//!
//! The gate is a separate nftables table. Its early forward chain drops every
//! packet unless the IPv4 or IPv6 family has an unexpired `accept` entry.

use crate::{DataplaneError, NetworkWriter};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

const OWNER_DIRECTORY: &str = "/var/lib/vnet/remote-routers";
const MAX_LEASE: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Owner {
    network: String,
    controller: String,
    node: String,
}

/// A network writer that can mutate only the router owned by the named controller
/// and node. The ownership marker remains after close, expiry, agent exit, or reboot.
pub struct RemoteNetworkWriter<'a> {
    inner: NetworkWriter<'a>,
    controller: String,
    node: String,
}

impl<'a> RemoteNetworkWriter<'a> {
    /// Claim a router for remote management. This explicitly installs the gate in
    /// its closed state before persisting the marker. Existing foreign ownership is
    /// never overwritten.
    pub fn claim(network: &'a str, controller: &str, node: &str) -> Result<Self, DataplaneError> {
        validate_identity(network, controller, node)?;
        #[cfg(target_os = "linux")]
        {
            let lock = super::linux::network_writer_lock(network)?;
            let requested = Owner {
                network: network.into(),
                controller: controller.into(),
                node: node.into(),
            };
            let existing = match read_owner(network) {
                Ok(existing) => existing,
                Err(error) => {
                    let router = super::linux::router_namespace_name(network);
                    if super::linux::ns_exists(&router) {
                        fail_closed(&router);
                    }
                    return Err(error);
                }
            };
            if existing.as_ref().is_some_and(|owner| owner != &requested) {
                return Err(DataplaneError::Authority(
                    "remote router is already claimed by a different owner".into(),
                ));
            }
            if existing.is_none() {
                // Refuse to adopt a leftover kernel guard with no durable owner
                // record. That state needs explicit administrator recovery.
                ensure_local_allowed(network)?;
            }
            let router = super::linux::router_namespace_name(network);
            super::linux::ensure_namespace(&router)?;
            if let Err(error) = ensure_guard_closed(&router) {
                fail_closed(&router);
                return Err(error);
            }
            let owner = Owner {
                network: network.into(),
                controller: controller.into(),
                node: node.into(),
            };
            write_owner(&owner)?;
            Ok(Self {
                inner: NetworkWriter {
                    network,
                    _lock: lock,
                },
                controller: controller.into(),
                node: node.into(),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (network, controller, node);
            Err(DataplaneError::Unsupported)
        }
    }

    /// Reopen a previously claimed router after checking its exact durable owner.
    /// The current timed grant is kept intact when the guard is already healthy.
    pub fn acquire(network: &'a str, controller: &str, node: &str) -> Result<Self, DataplaneError> {
        validate_identity(network, controller, node)?;
        #[cfg(target_os = "linux")]
        {
            let lock = super::linux::network_writer_lock(network)?;
            let router = super::linux::router_namespace_name(network);
            let owner = match read_owner(network) {
                Ok(Some(owner)) => owner,
                Ok(None) => {
                    if super::linux::ns_exists(&router) {
                        fail_closed(&router);
                    }
                    return Err(DataplaneError::Authority(
                        "remote router ownership marker is missing".into(),
                    ));
                }
                Err(error) => {
                    if super::linux::ns_exists(&router) {
                        fail_closed(&router);
                    }
                    return Err(error);
                }
            };
            if owner.controller != controller || owner.node != node {
                return Err(DataplaneError::Authority(
                    "remote router is owned by a different controller or node".into(),
                ));
            }
            super::linux::ensure_namespace(&router)?;
            if let Err(error) = ensure_guard_exists(&router) {
                fail_closed(&router);
                return Err(error);
            }
            Ok(Self {
                inner: NetworkWriter {
                    network,
                    _lock: lock,
                },
                controller: controller.into(),
                node: node.into(),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (network, controller, node);
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn controller(&self) -> &str {
        &self.controller
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    /// Recheck the kernel gate and its timed family entries without changing it.
    pub fn inspect(&self) -> Result<LeaseGateState, DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            let router = super::linux::router_namespace_name(self.inner.network);
            inspect_guard(&router)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    /// Empty the IPv4 and IPv6 lease entries in one nft transaction.
    pub fn close(&self) -> Result<(), DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            let router = super::linux::router_namespace_name(self.inner.network);
            if let Err(error) = ensure_guard_exists(&router)
                .and_then(|_| nft_batch(&router, "flush map inet vnet_lease active_family\n"))
            {
                fail_closed(&router);
                return Err(error);
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    /// Arm both address families together. Durations are rounded down to nft's
    /// millisecond resolution so the kernel cannot extend the requested deadline.
    pub fn arm(&self, remaining: Duration) -> Result<(), DataplaneError> {
        let milliseconds = remaining.as_millis();
        if milliseconds == 0 || remaining > MAX_LEASE || milliseconds > u64::MAX as u128 {
            return Err(DataplaneError::Authority(
                "lease duration is outside the supported range".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let router = super::linux::router_namespace_name(self.inner.network);
            let script = format!(
                "flush map inet vnet_lease active_family\nadd element inet vnet_lease active_family {{ ipv4 timeout {milliseconds}ms : accept, ipv6 timeout {milliseconds}ms : accept }}\n"
            );
            if let Err(error) =
                ensure_guard_exists(&router).and_then(|_| nft_batch(&router, &script))
            {
                fail_closed(&router);
                return Err(error);
            }
            let state = match inspect_guard(&router) {
                Ok(state) => state,
                Err(error) => {
                    fail_closed(&router);
                    return Err(error);
                }
            };
            if !state.open_ipv4 || !state.open_ipv6 {
                fail_closed(&router);
                return Err(DataplaneError::Authority(
                    "kernel did not arm both address families".into(),
                ));
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn reconcile(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
    ) -> Result<(), DataplaneError> {
        self.inner.reconcile(config, endpoints)
    }

    pub fn reconcile_with_removals(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
        removed: &[vnet_core::Endpoint],
    ) -> Result<(), DataplaneError> {
        self.inner
            .reconcile_with_removals(config, endpoints, removed)
    }

    pub fn dns_ready(&self, config: &vnet_core::NetworkConfig) -> Result<bool, DataplaneError> {
        self.inner.dns_ready(config)
    }

    pub fn remove_network(&self, endpoints: &[vnet_core::Endpoint]) -> Result<(), DataplaneError> {
        self.inner.remove_network(endpoints)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseGateState {
    pub installed: bool,
    pub open_ipv4: bool,
    pub open_ipv6: bool,
}

pub(crate) fn ensure_local_allowed(network: &str) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        match read_owner(network) {
            Ok(Some(_)) => Err(DataplaneError::RemoteOwned(network.into())),
            Ok(None) => {
                // The nft guard is a second durable-in-namespace signal. If its
                // marker was removed or lost, local reconcile still cannot
                // silently reopen a remotely managed router.
                let router = super::linux::router_namespace_name(network);
                if !super::linux::ns_exists(&router) {
                    return Ok(());
                }
                match super::linux::checked(
                    "ip",
                    &[
                        "netns",
                        "exec",
                        &router,
                        "nft",
                        "list",
                        "table",
                        "inet",
                        "vnet_lease",
                    ],
                ) {
                    Ok(_) => Err(DataplaneError::RemoteOwned(network.into())),
                    Err(DataplaneError::Command { stderr, .. })
                        if stderr.contains("No such file or directory")
                            || stderr.contains("does not exist") =>
                    {
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = network;
        Err(DataplaneError::Unsupported)
    }
}

fn validate_identity(network: &str, controller: &str, node: &str) -> Result<(), DataplaneError> {
    for (field, value) in [
        ("network", network),
        ("controller", controller),
        ("node", node),
    ] {
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            return Err(DataplaneError::Authority(format!(
                "invalid {field} identity"
            )));
        }
    }
    Ok(())
}

fn marker_path(network: &str) -> PathBuf {
    Path::new(OWNER_DIRECTORY).join(format!(
        "{}.json",
        super::linux::router_namespace_name(network)
    ))
}

#[cfg(target_os = "linux")]
fn read_owner(network: &str) -> Result<Option<Owner>, DataplaneError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if !secure_owner_directory(false)? {
        return Ok(None);
    }
    let path = marker_path(network);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata)
            if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o7777 != 0o600 =>
        {
            return Err(DataplaneError::Authority(
                "untrusted remote router ownership marker".into(),
            ));
        }
        Ok(_) => {}
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    if file.metadata()?.len() > 4096 {
        return Err(DataplaneError::Authority(
            "remote router ownership marker is oversized".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes)?;
    let owner: Owner = serde_json::from_slice(&bytes)
        .map_err(|error| DataplaneError::Authority(error.to_string()))?;
    if owner.network != network {
        return Err(DataplaneError::Authority(
            "remote router ownership marker has the wrong network".into(),
        ));
    }
    validate_identity(&owner.network, &owner.controller, &owner.node)?;
    Ok(Some(owner))
}

#[cfg(target_os = "linux")]
fn write_owner(owner: &Owner) -> Result<(), DataplaneError> {
    use std::os::unix::fs::OpenOptionsExt;

    let directory = Path::new(OWNER_DIRECTORY);
    secure_owner_directory(true)?;
    let path = marker_path(&owner.network);
    if let Some(existing) = read_owner(&owner.network)? {
        if existing == *owner {
            return Ok(());
        }
        return Err(DataplaneError::Authority(
            "remote router is already claimed by a different owner".into(),
        ));
    }
    let temp = directory.join(format!(
        "{}.{}.tmp",
        super::linux::router_namespace_name(&owner.network),
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    let encoded =
        serde_json::to_vec(owner).map_err(|error| DataplaneError::Authority(error.to_string()))?;
    if let Err(error) = file.write_all(&encoded).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }
    fs::rename(&temp, &path)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn secure_owner_directory(create: bool) -> Result<bool, DataplaneError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let base = Path::new("/var/lib/vnet");
    let directory = Path::new(OWNER_DIRECTORY);
    if create {
        fs::create_dir_all(directory)?;
    } else {
        match fs::symlink_metadata(directory) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
    for path in [base, directory] {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(DataplaneError::Authority(
                "untrusted remote router ownership directory".into(),
            ));
        }
    }
    if fs::symlink_metadata(directory)?.permissions().mode() & 0o777 != 0o700 {
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn ensure_guard_exists(router: &str) -> Result<(), DataplaneError> {
    if super::linux::checked(
        "ip",
        &[
            "netns",
            "exec",
            router,
            "nft",
            "list",
            "table",
            "inet",
            "vnet_lease",
        ],
    )
    .is_err()
    {
        let script = "add table inet vnet_lease\nadd map inet vnet_lease active_family { type nf_proto : verdict; flags timeout; }\nadd chain inet vnet_lease forward_guard { type filter hook forward priority -310; policy drop; }\nadd rule inet vnet_lease forward_guard meta nfproto vmap @active_family\n";
        super::linux::checked_stdin("ip", &["netns", "exec", router, "nft", "-f", "-"], script)?;
    }
    let output = super::linux::checked(
        "ip",
        &[
            "netns",
            "exec",
            router,
            "nft",
            "list",
            "table",
            "inet",
            "vnet_lease",
        ],
    )?;
    let rules = String::from_utf8_lossy(&output.stdout);
    if !guard_structure_valid(&rules) {
        return Err(DataplaneError::Authority(
            "remote lease firewall structure is missing or incompatible".into(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_guard_closed(router: &str) -> Result<(), DataplaneError> {
    ensure_guard_exists(router)?;
    nft_batch(router, "flush map inet vnet_lease active_family\n")
}

#[cfg(target_os = "linux")]
fn inspect_guard(router: &str) -> Result<LeaseGateState, DataplaneError> {
    let output = super::linux::checked(
        "ip",
        &[
            "netns",
            "exec",
            router,
            "nft",
            "list",
            "table",
            "inet",
            "vnet_lease",
        ],
    )?;
    let rules = String::from_utf8_lossy(&output.stdout);
    let installed = guard_structure_valid(&rules);
    if !installed {
        return Ok(LeaseGateState {
            installed: false,
            open_ipv4: false,
            open_ipv6: false,
        });
    }
    let entries = rules
        .split_once("elements = {")
        .and_then(|(_, tail)| tail.split_once('}').map(|(entries, _)| entries))
        .unwrap_or_default();
    let open_ipv4 = has_timed_accept(entries, "ipv4");
    let open_ipv6 = has_timed_accept(entries, "ipv6");
    Ok(LeaseGateState {
        installed,
        open_ipv4,
        open_ipv6,
    })
}

fn has_timed_accept(entries: &str, family: &str) -> bool {
    entries.split(',').any(|entry| {
        let entry = entry.trim();
        entry
            .strip_prefix(family)
            .is_some_and(|suffix| suffix.starts_with(' ') || suffix.starts_with(':'))
            && entry.contains(": accept")
            && entry.contains("expires")
    })
}

fn guard_structure_valid(rules: &str) -> bool {
    let map_valid = rules.contains("map active_family")
        && rules.contains("type nf_proto : verdict")
        && rules.contains("flags timeout");
    let Some((_, after_open)) = rules.split_once("chain forward_guard {") else {
        return false;
    };
    let Some((chain, _)) = after_open.split_once('}') else {
        return false;
    };
    let statements: Vec<_> = chain
        .lines()
        .map(str::trim)
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .collect();
    map_valid
        && statements.len() == 2
        && (statements[0] == "type filter hook forward priority -310; policy drop;"
            || statements[0] == "type filter hook forward priority raw - 10; policy drop;")
        && statements[1] == "meta nfproto vmap @active_family"
}

#[cfg(target_os = "linux")]
fn nft_batch(router: &str, script: &str) -> Result<(), DataplaneError> {
    super::linux::checked_stdin("ip", &["netns", "exec", router, "nft", "-f", "-"], script)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn fail_closed(router: &str) {
    let _ = nft_batch(router, "flush map inet vnet_lease active_family\n");
    let _ = super::linux::checked(
        "ip",
        &[
            "netns",
            "exec",
            router,
            "sysctl",
            "-q",
            "-w",
            "net.ipv4.ip_forward=0",
            "net.ipv6.conf.all.forwarding=0",
        ],
    );
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_structure_requires_early_drop_timeout_map_and_both_families() {
        let valid = "table inet vnet_lease {\n map active_family {\n  type nf_proto : verdict\n  flags timeout\n  elements = { ipv4 timeout 1s : accept expires 1s, ipv6 timeout 1s : accept expires 1s }\n }\n chain forward_guard {\n  type filter hook forward priority -310; policy drop;\n  meta nfproto vmap @active_family\n }\n}";
        assert!(guard_structure_valid(valid));
        assert!(!guard_structure_valid(
            &valid.replace("flags timeout", "flags interval")
        ));
        assert!(!guard_structure_valid(
            &valid.replace("policy drop;", "policy accept;")
        ));
        assert!(!guard_structure_valid(&valid.replace(
            "meta nfproto vmap @active_family",
            "accept\n  meta nfproto vmap @active_family"
        )));
        let listed = valid
            .replace("chain forward_guard {", "chain forward_guard { # handle 3")
            .replace("priority -310", "priority raw - 10");
        assert!(guard_structure_valid(&listed));
    }

    #[test]
    fn inspect_accepts_kernel_listing_of_timed_verdicts() {
        let listed = "table inet vnet_lease { map active_family { type nf_proto : verdict; flags timeout; elements = { ipv4 : accept expires 400ms, ipv6 : accept expires 400ms } } }";
        let entries = listed
            .split_once("elements = {")
            .and_then(|(_, tail)| tail.split_once('}').map(|(entries, _)| entries))
            .unwrap_or_default();
        assert!(has_timed_accept(entries, "ipv4"));
        assert!(has_timed_accept(entries, "ipv6"));
        assert!(!has_timed_accept(entries, "ip"));
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    fn linux_lease_map_expires_both_families_closed() {
        struct Cleanup {
            network: String,
            router: String,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = super::super::linux::checked("ip", &["netns", "del", &self.router]);
                let _ = fs::remove_file(marker_path(&self.network));
            }
        }

        let network = format!("lease-expiry-{}", std::process::id());
        let router = super::super::linux::router_namespace_name(&network);
        let _cleanup = Cleanup {
            network: network.clone(),
            router,
        };
        let writer = RemoteNetworkWriter::claim(&network, "controller-test", "node-test").unwrap();
        let closed = writer.inspect().unwrap();
        assert!(closed.installed);
        assert!(!closed.open_ipv4 && !closed.open_ipv6);

        writer.arm(Duration::from_millis(500)).unwrap();
        let open = writer.inspect().unwrap();
        assert!(open.open_ipv4 && open.open_ipv6);
        std::thread::sleep(Duration::from_millis(800));
        let expired = writer.inspect().unwrap();
        assert!(!expired.open_ipv4 && !expired.open_ipv6);
    }
}
