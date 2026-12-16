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

const OWNER_BASE: &str = "/var/lib/vnet-agent";
const OWNER_DIRECTORY: &str = "/var/lib/vnet-agent/remote-routers";
#[cfg(target_os = "linux")]
const LEGACY_OWNER_BASE: &str = "/var/lib/vnet";
#[cfg(target_os = "linux")]
const LEGACY_OWNER_DIRECTORY: &str = "/var/lib/vnet/remote-routers";
const MAX_LEASE: Duration = Duration::from_secs(24 * 60 * 60);
const LEASE_INSTALL_RESERVE: Duration = Duration::from_millis(250);
const LEASE_COARSE_READBACK_RESERVE: Duration = Duration::from_millis(1_250);

fn lease_install_reserve(remaining: Duration) -> Duration {
    if remaining >= Duration::from_millis(2_250) {
        LEASE_COARSE_READBACK_RESERVE
    } else {
        LEASE_INSTALL_RESERVE
    }
}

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenMode {
    Claim,
    Reopen,
    Poll,
}

impl<'a> RemoteNetworkWriter<'a> {
    /// Explicitly create the router and close its gate.
    pub fn claim(network: &'a str, controller: &str, node: &str) -> Result<Self, DataplaneError> {
        Self::open(network, controller, node, OpenMode::Claim)
    }

    /// Reopen a claimed assignment without recreating a withdrawn router.
    pub fn acquire(network: &'a str, controller: &str, node: &str) -> Result<Self, DataplaneError> {
        Self::open(network, controller, node, OpenMode::Reopen)
    }

    /// Hold the existing writer lock across a poll. Claim an unmanaged router
    /// closed, but leave an absent namespace absent until policy is staged.
    pub fn for_poll(
        network: &'a str,
        controller: &str,
        node: &str,
    ) -> Result<Self, DataplaneError> {
        Self::open(network, controller, node, OpenMode::Poll)
    }

    /// Lock an already claimed assignment for shutdown without creating a
    /// router or ownership marker.
    pub fn existing_for_close(
        network: &'a str,
        controller: &str,
        node: &str,
    ) -> Result<Option<Self>, DataplaneError> {
        validate_identity(network, controller, node)?;
        let lock = super::linux::network_writer_lock(network)?;
        let Some(owner) = read_owner(network)? else {
            let router = super::linux::router_namespace_name(network);
            if !namespace_present(&router)? {
                return Ok(None);
            }
            // A local router can have the same name. Only the lease table
            // identifies an orphaned remote router without an owner marker.
            if lease_guard_present(&router)? {
                fail_closed(&router);
            }
            return Err(DataplaneError::Authority(
                "remote router ownership marker is missing".into(),
            ));
        };
        if owner.controller != controller || owner.node != node {
            return Err(DataplaneError::Authority(
                "remote router is owned by a different controller or node".into(),
            ));
        }
        Ok(Some(Self {
            inner: NetworkWriter {
                network,
                _lock: lock,
            },
            controller: owner.controller,
            node: owner.node,
        }))
    }

    fn open(
        network: &'a str,
        controller: &str,
        node: &str,
        mode: OpenMode,
    ) -> Result<Self, DataplaneError> {
        validate_identity(network, controller, node)?;
        let lock = super::linux::network_writer_lock(network)?;
        let router = super::linux::router_namespace_name(network);
        let exists = namespace_present(&router)?;
        let requested = Owner {
            network: network.into(),
            controller: controller.into(),
            node: node.into(),
        };
        let owner = read_owner(network).inspect_err(|_| {
            if exists {
                fail_closed(&router);
            }
        })?;
        if owner.as_ref().is_some_and(|owned| owned != &requested) {
            return Err(DataplaneError::Authority(
                "remote router is owned by a different controller or node".into(),
            ));
        }
        if owner.is_none() {
            if mode == OpenMode::Reopen {
                if exists {
                    fail_closed(&router);
                }
                return Err(DataplaneError::Authority(
                    "remote router ownership marker is missing".into(),
                ));
            }
            // Never adopt an orphaned kernel guard after marker loss.
            ensure_local_allowed(network)?;
        }
        if mode == OpenMode::Claim && !exists {
            super::linux::ensure_namespace(&router)?;
        }
        if exists || mode == OpenMode::Claim {
            let result = if owner.is_none() || mode == OpenMode::Claim {
                ensure_guard_closed(&router)
            } else {
                ensure_guard_exists(&router)
            };
            result.inspect_err(|_| fail_closed(&router))?;
        }
        if owner.is_none() {
            write_owner(&requested)?;
        }
        Ok(Self {
            inner: NetworkWriter {
                network,
                _lock: lock,
            },
            controller: requested.controller,
            node: requested.node,
        })
    }
    pub fn router_present(&self) -> Result<bool, DataplaneError> {
        namespace_present(&super::linux::router_namespace_name(self.inner.network))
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
            if !namespace_present(&router)? {
                return Ok(LeaseGateState::default());
            }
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
            if !namespace_present(&router)? {
                return Ok(());
            }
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

    /// Arm both families for at most the available duration, including setup.
    pub fn arm(&self, remaining: Duration) -> Result<(), DataplaneError> {
        if remaining > MAX_LEASE {
            return Err(DataplaneError::Authority(
                "lease exceeds the supported maximum".into(),
            ));
        }
        let start = std::time::Instant::now();
        self.arm_with_remaining(|| remaining.checked_sub(start.elapsed()))
    }

    /// Read the grant clock after spawning the nft child and again after
    /// kernel verification. The remote agent supplies its suspend-aware clock.
    pub fn arm_with_remaining(
        &self,
        remaining: impl Fn() -> Option<Duration>,
    ) -> Result<(), DataplaneError> {
        self.arm_with_hook(remaining, || Ok(()))
    }

    fn arm_with_hook(
        &self,
        remaining: impl Fn() -> Option<Duration>,
        after_spawn: impl FnOnce() -> Result<(), DataplaneError>,
    ) -> Result<(), DataplaneError> {
        let router = super::linux::router_namespace_name(self.inner.network);
        let result = (|| {
            ensure_guard_exists(&router)?;
            super::linux::checked_stdin_with_after_spawn(
                "ip",
                &["netns", "exec", &router, "nft", "-f", "-"],
                || {
                    // This reserve starts only after the ip/nft command has
                    // been spawned. Time spent queueing before dispatch must
                    // not be allowed to age the timeout before nft receives it.
                    after_spawn()?;
                    remaining()
                        .and_then(|time| time.checked_sub(lease_install_reserve(time)))
                        .filter(|time| time.as_millis() > 0)
                        .map(|_| ())
                        .ok_or(DataplaneError::LeaseExpired)
                },
                || {
                    let time = remaining().ok_or(DataplaneError::LeaseExpired)?;
                    if time > MAX_LEASE {
                        return Err(DataplaneError::Authority(
                            "lease exceeds the supported maximum".into(),
                        ));
                    }
                    // Longer timeouts get reserve for whole-second nft
                    // readback, plus dispatch and verification time.
                    let milliseconds = time
                        .checked_sub(lease_install_reserve(time))
                        .filter(|time| time.as_millis() > 0)
                        .ok_or(DataplaneError::LeaseExpired)?
                        .as_millis();
                    Ok(format!("flush map inet vnet_lease active_family
add element inet vnet_lease active_family {{ ipv4 timeout {milliseconds}ms : accept, ipv6 timeout {milliseconds}ms : accept }}
"))
                },
            )?;
            let (gate, longest) = inspect_guard_expiry(&router)?;
            let left = remaining().ok_or(DataplaneError::LeaseExpired)?;
            if !gate.installed || !gate.open_ipv4 || !gate.open_ipv6 {
                return Err(DataplaneError::Authority(
                    "kernel did not arm both lease families".into(),
                ));
            }
            // nft rounds expiry text down to the finest unit it prints. Add
            // that unit so the parsed value becomes an upper bound before
            // comparing it to the grant clock. The install reserve covers
            // time between the kernel readback and this later clock sample.
            if longest
                .0
                .checked_add(longest.1)
                .is_none_or(|ttl| ttl > left)
            {
                return Err(DataplaneError::LeaseExpired);
            }
            Ok(())
        })();
        if result.is_err() {
            // Revoke the lease first. Leave normal forwarding ready for a
            // future validated grant if the empty map can be confirmed.
            self.close().map_err(|close_error| {
                DataplaneError::Authority(format!(
                    "lease arm failed ({}) and closing the lease gate failed ({close_error})",
                    result.as_ref().unwrap_err()
                ))
            })?;
        }
        result
    }

    pub fn reconcile(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
    ) -> Result<(), DataplaneError> {
        self.reconcile_with_removals(config, endpoints, &[])
    }

    pub fn reconcile_with_removals(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
        removed: &[vnet_core::Endpoint],
    ) -> Result<(), DataplaneError> {
        self.reconcile_with_peering(config, endpoints, removed, &[])
    }

    pub fn reconcile_with_peering(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
        removed: &[vnet_core::Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
    ) -> Result<(), DataplaneError> {
        self.reconcile_with_policy_endpoints(config, endpoints, endpoints, removed, peers)
    }

    pub fn reconcile_with_policy_endpoints(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
        policy_endpoints: &[vnet_core::Endpoint],
        removed: &[vnet_core::Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
    ) -> Result<(), DataplaneError> {
        self.reconcile_with_decision_capture(
            config,
            endpoints,
            policy_endpoints,
            removed,
            peers,
            None,
        )
    }

    pub fn reconcile_with_decision_capture(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
        policy_endpoints: &[vnet_core::Endpoint],
        removed: &[vnet_core::Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<super::DecisionCaptureConfig>,
    ) -> Result<(), DataplaneError> {
        self.inner.check_scope(&config.network.name)?;
        let router = super::linux::router_namespace_name(self.inner.network);
        if !namespace_present(&router)? {
            super::linux::ensure_namespace(&router)?;
            ensure_guard_closed(&router).inspect_err(|_| fail_closed(&router))?;
        }
        // A changed authority snapshot can revoke an established flow even when
        // the new firewall still contains broader allow rules. Empty conntrack
        // while the authority gate is closed so no revoked flow survives rearm.
        let output = std::process::Command::new("ip")
            .args(["netns", "exec", &router, "conntrack", "-F"])
            .output()?;
        if !output.status.success() {
            return Err(DataplaneError::Command {
                program: "ip".into(),
                arguments: format!("netns exec {router} conntrack -F"),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
        self.inner.reconcile_with_decision_capture(
            config,
            endpoints,
            policy_endpoints,
            removed,
            peers,
            capture,
        )
    }

    /// Edit observers under the existing writer lock. This does not enter
    /// the revocation path, rearm the lease or flush established flows.
    pub fn update_decision_capture(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
        policy_endpoints: &[vnet_core::Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<super::DecisionCaptureConfig>,
        expected: (&str, (u64, u64)),
    ) -> Result<(), DataplaneError> {
        self.inner.update_decision_capture(
            config,
            endpoints,
            policy_endpoints,
            peers,
            capture,
            expected,
        )
    }

    pub fn decision_capture_matches(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
        policy_endpoints: &[vnet_core::Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: super::DecisionCaptureConfig,
        expected: (&str, (u64, u64)),
    ) -> Result<bool, DataplaneError> {
        self.inner.decision_capture_matches(
            config,
            endpoints,
            policy_endpoints,
            peers,
            capture,
            expected,
        )
    }

    pub fn clear_decision_capture(&self) -> Result<(), DataplaneError> {
        self.inner.clear_decision_capture()
    }

    pub fn enforcement_fingerprint(
        &self,
        config: &vnet_core::NetworkConfig,
    ) -> Result<String, DataplaneError> {
        self.inner.enforcement_fingerprint(config)
    }

    /// Namespace identity used to detect router recreation while a decision
    /// collector thread still pins the former namespace. Observation must
    /// never recreate a withdrawn router or install a new lease guard.
    pub fn decision_capture_namespace_identity_for(
        &self,
        network: &str,
    ) -> Result<(u64, u64), DataplaneError> {
        self.inner.check_scope(network)?;
        self.inner
            .existing_decision_capture_namespace_identity()?
            .ok_or_else(|| DataplaneError::Authority("decision capture router is absent".into()))
    }

    pub fn dns_ready(&self, config: &vnet_core::NetworkConfig) -> Result<bool, DataplaneError> {
        self.inner.dns_ready(config)
    }

    pub fn dns_state_ready(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
    ) -> Result<bool, DataplaneError> {
        self.inner.dns_state_ready(config, endpoints)
    }

    /// Recheck gateway uplink attestation, egress rules, and endpoint routes.
    pub fn gateway_ready(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
    ) -> Result<bool, DataplaneError> {
        self.inner.gateway_ready(config, endpoints)
    }

    /// Check assigned endpoint links and their router host routes.
    pub fn endpoint_routes_ready(
        &self,
        endpoints: &[vnet_core::Endpoint],
    ) -> Result<bool, DataplaneError> {
        self.inner.endpoint_routes_ready(endpoints)
    }

    /// Verify endpoint links, assigned addresses, and network routes before a
    /// remote agent reuses a same-revision lease.
    pub fn endpoint_state_ready(
        &self,
        config: &vnet_core::NetworkConfig,
        endpoints: &[vnet_core::Endpoint],
    ) -> Result<bool, DataplaneError> {
        Ok(self.inner.endpoints_ready(endpoints)?
            && self.inner.endpoint_addresses_ready(config, endpoints)?
            && self.inner.endpoint_routes_ready(endpoints)?
            && self
                .inner
                .endpoint_network_routes_ready(config, endpoints)?)
    }

    /// Whether the private DNS listeners are owned by this process.
    pub fn owns_dns(&self) -> bool {
        super::linux::owns_dns(self.inner.network)
    }

    pub fn remove_network(&self, endpoints: &[vnet_core::Endpoint]) -> Result<(), DataplaneError> {
        self.inner.remove_network(endpoints)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeaseGateState {
    pub installed: bool,
    pub open_ipv4: bool,
    pub open_ipv6: bool,
}

/// Confirm that every live vNET remote router has an intact, empty lease gate.
/// The caller must keep the managed agent stopped until system sleep ends.
#[cfg(target_os = "linux")]
pub fn verify_system_sleep_fenced() -> Result<(), DataplaneError> {
    let namespaces = match fs::read_dir("/run/netns") {
        Ok(namespaces) => namespaces,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for namespace in namespaces {
        let name = namespace?.file_name();
        if name.as_encoded_bytes().starts_with(b"vnet-r-") {
            let router = name.to_str().ok_or_else(|| {
                DataplaneError::Authority("cannot read vNET router namespace name".into())
            })?;
            if super::linux::remove_unmounted_namespace_placeholder(router)? {
                continue;
            }
            verify_router_fenced(router)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_router_fenced(router: &str) -> Result<(), DataplaneError> {
    let Some(owner) = read_router_owner(router)? else {
        let tables =
            super::linux::checked("ip", &["netns", "exec", router, "nft", "list", "tables"])?;
        if String::from_utf8_lossy(&tables.stdout)
            .lines()
            .any(|table| table.trim() == "table inet vnet_lease")
        {
            return Err(DataplaneError::Authority(format!(
                "remote router {router} has a lease gate but no owner"
            )));
        }
        return Ok(());
    };

    if super::linux::router_namespace_name(&owner.network) != router {
        return Err(DataplaneError::Authority(format!(
            "remote router {router} has an invalid owner"
        )));
    }
    let _lock = super::linux::network_writer_lock(&owner.network)?;
    if read_owner(&owner.network)?.as_ref() != Some(&owner) {
        return Err(DataplaneError::Authority(format!(
            "remote router {router} changed ownership during sleep preparation"
        )));
    }
    let rules = lease_guard_rules(router)?;
    let empty_map = rules
        .split_once("map active_family {")
        .and_then(|(_, tail)| tail.split_once('}'))
        .is_some_and(|(map, _)| {
            map.lines()
                .map(|line| line.trim().trim_end_matches(';'))
                .filter(|line| !line.is_empty())
                .eq(["type nf_proto : verdict", "flags timeout"])
        });
    if !guard_structure_valid(&rules) || !empty_map {
        return Err(DataplaneError::Authority(format!(
            "remote router {router} does not have a verified closed lease gate"
        )));
    }
    Ok(())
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
                super::linux::remove_unmounted_namespace_placeholder(&router)?;
                if super::linux::ns_exists(&router) && lease_guard_present(&router)? {
                    return Err(DataplaneError::RemoteOwned(network.into()));
                }
                Ok(())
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

#[cfg(target_os = "linux")]
fn lease_guard_present(router: &str) -> Result<bool, DataplaneError> {
    match super::linux::checked(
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
    ) {
        Ok(_) => Ok(true),
        Err(error) if nft_table_missing(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn nft_table_missing(error: &DataplaneError) -> bool {
    matches!(
        error,
        DataplaneError::Command {
            code: Some(1),
            stderr,
            ..
        } if stderr.contains("No such file or directory") || stderr.contains("does not exist")
    )
}

pub(super) fn namespace_present(router: &str) -> Result<bool, DataplaneError> {
    Ok(Path::new("/run/netns").join(router).try_exists()?)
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
    let owner = read_router_owner(&super::linux::router_namespace_name(network))?;
    if owner.as_ref().is_some_and(|owner| owner.network != network) {
        return Err(DataplaneError::Authority(
            "remote router ownership marker has the wrong network".into(),
        ));
    }
    Ok(owner)
}

#[cfg(target_os = "linux")]
fn read_router_owner(router: &str) -> Result<Option<Owner>, DataplaneError> {
    let name = format!("{router}.json");
    let owner = if protected_owner_directory(OWNER_BASE, OWNER_DIRECTORY, false)? {
        read_owner_marker(&Path::new(OWNER_DIRECTORY).join(&name))?
    } else {
        None
    };
    // Packaged local deployments deliberately give operators write access to
    // the old parent. Only earlier manually secured installs can use it.
    let legacy_path = Path::new(LEGACY_OWNER_DIRECTORY).join(name);
    let legacy = if trusted_owner_parent(Path::new(LEGACY_OWNER_BASE))?
        && protected_owner_directory(LEGACY_OWNER_BASE, LEGACY_OWNER_DIRECTORY, false)?
    {
        read_owner_marker(&legacy_path)?
    } else {
        if owner.is_none() {
            match fs::symlink_metadata(&legacy_path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
                Ok(_) => {
                    return Err(DataplaneError::Authority(
                        "remote router ownership record needs secure migration".into(),
                    ));
                }
            }
        }
        None
    };
    if owner
        .as_ref()
        .zip(legacy.as_ref())
        .is_some_and(|(a, b)| a != b)
    {
        return Err(DataplaneError::Authority(
            "remote router ownership records disagree".into(),
        ));
    }
    Ok(owner.or(legacy))
}

#[cfg(target_os = "linux")]
fn read_owner_marker(path: &Path) -> Result<Option<Owner>, DataplaneError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    match fs::symlink_metadata(path) {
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
        .open(path)?;
    if file.metadata()?.len() > 4096 {
        return Err(DataplaneError::Authority(
            "remote router ownership marker is oversized".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes)?;
    let owner: Owner = serde_json::from_slice(&bytes)
        .map_err(|error| DataplaneError::Authority(error.to_string()))?;
    validate_identity(&owner.network, &owner.controller, &owner.node)?;
    Ok(Some(owner))
}

#[cfg(target_os = "linux")]
fn write_owner(owner: &Owner) -> Result<(), DataplaneError> {
    use std::os::unix::fs::OpenOptionsExt;

    let directory = Path::new(OWNER_DIRECTORY);
    protected_owner_directory(OWNER_BASE, OWNER_DIRECTORY, true)?;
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
fn trusted_owner_parent(base: &Path) -> Result<bool, DataplaneError> {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(base) {
        Ok(metadata) => {
            Ok(metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os = "linux")]
fn protected_owner_directory(
    base: &str,
    directory: &str,
    create: bool,
) -> Result<bool, DataplaneError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    let create_directory = |path| match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    };
    if create {
        create_directory(base)?;
    } else if !Path::new(base).try_exists()? {
        return Ok(false);
    }
    if !trusted_owner_parent(Path::new(base))? {
        return Err(DataplaneError::Authority(
            "untrusted remote router ownership directory parent".into(),
        ));
    }
    if create {
        create_directory(directory)?;
    }
    match fs::symlink_metadata(directory) {
        Ok(metadata)
            if metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o777 == 0o700 =>
        {
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => Ok(false),
        Err(error) => Err(error.into()),
        Ok(_) => Err(DataplaneError::Authority(
            "untrusted remote router ownership directory".into(),
        )),
    }
}

#[cfg(target_os = "linux")]
fn ensure_guard_exists(router: &str) -> Result<(), DataplaneError> {
    match super::linux::checked(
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
    ) {
        Ok(_) => {}
        Err(error) if nft_table_missing(&error) => {
            let script = "add table inet vnet_lease\nadd map inet vnet_lease active_family { type nf_proto : verdict; flags timeout; }\nadd chain inet vnet_lease forward_guard { type filter hook forward priority -310; policy drop; }\nadd rule inet vnet_lease forward_guard meta nfproto vmap @active_family\n";
            super::linux::checked_stdin(
                "ip",
                &["netns", "exec", router, "nft", "-f", "-"],
                script,
            )?;
        }
        Err(error) => return Err(error),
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
pub(super) fn ensure_guard_closed(router: &str) -> Result<(), DataplaneError> {
    ensure_guard_exists(router)?;
    nft_batch(router, "flush map inet vnet_lease active_family\n")
}

#[cfg(target_os = "linux")]
fn inspect_guard(router: &str) -> Result<LeaseGateState, DataplaneError> {
    Ok(inspect_guard_expiry(router)?.0)
}

fn inspect_guard_expiry(
    router: &str,
) -> Result<(LeaseGateState, (Duration, Duration)), DataplaneError> {
    let rules = lease_guard_rules(router)?;
    let installed = guard_structure_valid(&rules);
    if !installed {
        return Ok((
            LeaseGateState {
                installed: false,
                open_ipv4: false,
                open_ipv6: false,
            },
            (Duration::ZERO, Duration::ZERO),
        ));
    }
    let entries = rules
        .split_once("elements = {")
        .and_then(|(_, tail)| tail.split_once('}').map(|(entries, _)| entries))
        .unwrap_or_default();
    let ipv4 = timed_accept(entries, "ipv4");
    let ipv6 = timed_accept(entries, "ipv6");
    Ok((
        LeaseGateState {
            installed,
            open_ipv4: ipv4.is_some(),
            open_ipv6: ipv6.is_some(),
        },
        match (ipv4, ipv6) {
            (Some(a), Some(b)) => {
                if a.0 >= b.0 {
                    a
                } else {
                    b
                }
            }
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => (Duration::ZERO, Duration::ZERO),
        },
    ))
}

fn lease_guard_rules(router: &str) -> Result<String, DataplaneError> {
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
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn timed_accept(entries: &str, family: &str) -> Option<(Duration, Duration)> {
    entries.split(',').find_map(|entry| {
        let mut words = entry.split_whitespace();
        if words.next()? != family || !entry.contains(": accept") {
            return None;
        }
        words.find(|w| *w == "expires")?;
        nft_duration_with_resolution(words.next()?)
    })
}

#[cfg(test)]
fn nft_duration(text: &str) -> Option<Duration> {
    nft_duration_with_resolution(text).map(|(duration, _)| duration)
}

fn nft_duration_with_resolution(mut text: &str) -> Option<(Duration, Duration)> {
    let mut millis = 0_u64;
    let mut resolution = Duration::from_millis(1);
    while !text.is_empty() {
        let digits = text.find(|c: char| !c.is_ascii_digit())?;
        let value = text[..digits].parse::<u64>().ok()?;
        let suffix = &text[digits..];
        let (unit, factor) = [
            ("ms", 1),
            ("s", 1_000),
            ("m", 60_000),
            ("h", 3_600_000),
            ("d", 86_400_000),
        ]
        .into_iter()
        .find(|(unit, _)| suffix.starts_with(unit))?;
        // Later, smaller units make the displayed value more precise (for
        // example `59s996ms` has millisecond resolution, while `59s` has
        // whole-second resolution).
        resolution = Duration::from_millis(factor);
        millis = millis.checked_add(value.checked_mul(factor)?)?;
        text = &suffix[unit.len()..];
    }
    (millis > 0).then(|| (Duration::from_millis(millis), resolution))
}

fn guard_structure_valid(rules: &str) -> bool {
    // A dormant table prints its base chains normally but has no registered hooks.
    let table_active = !rules.lines().map(str::trim).any(|line| {
        line.strip_prefix("flags ").is_some_and(|flags| {
            flags
                .split(|c: char| c == ',' || c.is_ascii_whitespace() || c == ';')
                .any(|flag| flag == "dormant")
        })
    });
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
    table_active
        && map_valid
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
pub(super) fn fail_closed(router: &str) {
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
    fn only_a_confirmed_missing_nft_table_is_installable() {
        let missing = DataplaneError::Command {
            program: "ip".into(),
            arguments: "netns exec router nft list table inet vnet_lease".into(),
            code: Some(1),
            stderr: "Error: No such file or directory".into(),
        };
        let interrupted = DataplaneError::Command {
            program: "ip".into(),
            arguments: "netns exec router nft list table inet vnet_lease".into(),
            code: None,
            stderr: "terminated by signal".into(),
        };
        let permission_denied = DataplaneError::Command {
            program: "ip".into(),
            arguments: "netns exec router nft list table inet vnet_lease".into(),
            code: Some(1),
            stderr: "Operation not permitted".into(),
        };
        assert!(nft_table_missing(&missing));
        assert!(!nft_table_missing(&interrupted));
        assert!(!nft_table_missing(&permission_denied));
    }

    struct TestRouter {
        network: String,
        router: String,
    }
    impl TestRouter {
        fn new(prefix: &str) -> Self {
            let network = format!("{prefix}-{}-{}", std::process::id(), fresh_test_suffix());
            let router = super::super::linux::router_namespace_name(&network);
            assert!(!namespace_present(&router).unwrap());
            assert!(read_owner(&network).unwrap().is_none());
            Self { network, router }
        }
    }

    fn fresh_test_suffix() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }
    impl Drop for TestRouter {
        fn drop(&mut self) {
            if namespace_present(&self.router).unwrap_or(false) {
                let _ = super::super::linux::checked("ip", &["netns", "del", &self.router]);
            }
            // WSL and some containerized test hosts retain the namespace's
            // nsfs bind mount after `ip netns del`; remove only this fixture's
            // uniquely named path so repeated lease tests can recreate it.
            let namespace_path = Path::new("/run/netns").join(&self.router);
            if fs::symlink_metadata(&namespace_path)
                .is_ok_and(|metadata| metadata.file_type().is_file())
            {
                let _ = std::process::Command::new("umount")
                    .arg(&namespace_path)
                    .status();
            }
            let _ = fs::remove_file(namespace_path);
            let _ = fs::remove_file(marker_path(&self.network));
        }
    }

    #[test]
    #[ignore = "requires root for the network writer lock"]
    fn remote_close_without_claim_leaves_router_and_marker_absent() {
        let fixture = TestRouter::new("vnet-close-unclaimed");
        let writer =
            RemoteNetworkWriter::existing_for_close(&fixture.network, "controller", "node")
                .unwrap();
        assert!(writer.is_none());
        assert!(!namespace_present(&fixture.router).unwrap());
        assert!(read_owner(&fixture.network).unwrap().is_none());
    }

    #[test]
    #[ignore = "requires root for the remote ownership marker"]
    fn remote_close_withdrawn_claim_does_not_recreate_router() {
        let fixture = TestRouter::new("vnet-close-withdrawn");
        drop(RemoteNetworkWriter::for_poll(&fixture.network, "controller", "node").unwrap());
        let writer =
            RemoteNetworkWriter::existing_for_close(&fixture.network, "controller", "node")
                .unwrap()
                .unwrap();
        writer.close().unwrap();
        assert!(!writer.router_present().unwrap());
        assert!(read_owner(&fixture.network).unwrap().is_some());
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    fn remote_close_owned_gate_flushes_both_families() {
        let fixture = TestRouter::new("vnet-close-owned");
        let writer = RemoteNetworkWriter::claim(&fixture.network, "controller", "node").unwrap();
        writer.arm(Duration::from_secs(60)).unwrap();
        let gate = writer.inspect().unwrap();
        assert!(gate.open_ipv4 && gate.open_ipv6);
        drop(writer);

        let writer =
            RemoteNetworkWriter::existing_for_close(&fixture.network, "controller", "node")
                .unwrap()
                .unwrap();
        writer.close().unwrap();
        let gate = writer.inspect().unwrap();
        assert!(gate.installed && !gate.open_ipv4 && !gate.open_ipv6);
    }

    #[test]
    #[ignore = "requires root, a network namespace, and nftables"]
    fn suspend_fence_readback_requires_an_owned_closed_gate() {
        let fixture = TestRouter::new("vnet-sleep-verify");
        let writer = RemoteNetworkWriter::claim(&fixture.network, "controller", "node").unwrap();
        drop(writer);
        verify_router_fenced(&fixture.router).unwrap();

        let writer = RemoteNetworkWriter::acquire(&fixture.network, "controller", "node").unwrap();
        writer.arm(Duration::from_secs(30)).unwrap();
        drop(writer);
        assert!(verify_router_fenced(&fixture.router).is_err());
        let writer = RemoteNetworkWriter::acquire(&fixture.network, "controller", "node").unwrap();
        assert!(writer.inspect().unwrap().open_ipv4);
        assert!(writer.inspect().unwrap().open_ipv6);
        writer.close().unwrap();
        drop(writer);
        verify_router_fenced(&fixture.router).unwrap();

        fs::remove_file(marker_path(&fixture.network)).unwrap();
        assert!(verify_router_fenced(&fixture.router).is_err());
    }

    #[test]
    #[ignore = "requires root, a network namespace, and nftables"]
    fn suspend_fence_rejects_a_dormant_guard_with_an_empty_gate() {
        let fixture = TestRouter::new("vnet-sleep-dormant");
        drop(RemoteNetworkWriter::claim(&fixture.network, "controller", "node").unwrap());
        verify_router_fenced(&fixture.router).unwrap();
        nft_batch(
            &fixture.router,
            "add table inet vnet_lease { flags dormant; }\n",
        )
        .unwrap();
        assert!(
            lease_guard_rules(&fixture.router)
                .unwrap()
                .contains("flags dormant")
        );
        assert!(verify_router_fenced(&fixture.router).is_err());
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    fn remote_close_rejects_foreign_owner_without_mutating_gate() {
        let fixture = TestRouter::new("vnet-close-foreign");
        let writer = RemoteNetworkWriter::claim(&fixture.network, "controller", "node").unwrap();
        writer.arm(Duration::from_secs(60)).unwrap();
        drop(writer);

        for (controller, node) in [("other-controller", "node"), ("controller", "other-node")] {
            assert!(matches!(
                RemoteNetworkWriter::existing_for_close(&fixture.network, controller, node),
                Err(DataplaneError::Authority(_))
            ));
            let gate = inspect_guard(&fixture.router).unwrap();
            assert!(gate.open_ipv4 && gate.open_ipv6);
        }
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables"]
    fn remote_close_preserves_local_router_forwarding() {
        use super::super::linux::{checked, ensure_namespace};

        let fixture = TestRouter::new("vnet-close-local");
        let router = &fixture.router;
        ensure_namespace(router).unwrap();
        checked(
            "ip",
            &[
                "netns",
                "exec",
                router,
                "sysctl",
                "-qw",
                "net.ipv4.ip_forward=1",
                "net.ipv6.conf.all.forwarding=1",
            ],
        )
        .unwrap();
        let forwarding = || {
            checked(
                "ip",
                &[
                    "netns",
                    "exec",
                    router,
                    "sysctl",
                    "-n",
                    "net.ipv4.ip_forward",
                    "net.ipv6.conf.all.forwarding",
                ],
            )
            .unwrap()
            .stdout
        };
        assert_eq!(forwarding(), b"1\n1\n");

        let result =
            RemoteNetworkWriter::existing_for_close(&fixture.network, "controller", "node");
        assert_eq!(forwarding(), b"1\n1\n");
        assert!(matches!(result, Err(DataplaneError::Authority(_))));
        assert!(read_owner(&fixture.network).unwrap().is_none());
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    fn remote_close_fences_orphan_router_without_claiming_it() {
        let fixture = TestRouter::new("vnet-close-orphan");
        let writer = RemoteNetworkWriter::claim(&fixture.network, "controller", "node").unwrap();
        writer.arm(Duration::from_secs(60)).unwrap();
        drop(writer);
        fs::remove_file(marker_path(&fixture.network)).unwrap();

        assert!(matches!(
            RemoteNetworkWriter::existing_for_close(&fixture.network, "controller", "node"),
            Err(DataplaneError::Authority(_))
        ));
        let gate = inspect_guard(&fixture.router).unwrap();
        assert!(gate.installed && !gate.open_ipv4 && !gate.open_ipv6);
        assert!(read_owner(&fixture.network).unwrap().is_none());
    }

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
        assert!(timed_accept(entries, "ipv4").is_some());
        assert!(timed_accept(entries, "ipv6").is_some());
        assert!(timed_accept(entries, "ip").is_none());
        assert_eq!(
            nft_duration("1m2s340ms"),
            Some(Duration::from_millis(62_340))
        );
        assert_eq!(nft_duration("0ms"), None);
        assert_eq!(
            nft_duration_with_resolution("59m54s968ms"),
            Some((Duration::from_millis(3_594_968), Duration::from_millis(1)))
        );
        assert_eq!(
            nft_duration_with_resolution("844ms"),
            Some((Duration::from_millis(844), Duration::from_millis(1)))
        );
        assert_eq!(
            nft_duration_with_resolution("59s"),
            Some((Duration::from_secs(59), Duration::from_secs(1)))
        );
        assert_eq!(
            lease_install_reserve(Duration::from_secs(300)),
            Duration::from_millis(1_250)
        );
        assert_eq!(
            lease_install_reserve(Duration::from_secs(1)),
            Duration::from_millis(250)
        );
    }

    #[test]
    #[ignore = "requires root, iproute2, conntrack and nftables with NFLOG and timed verdict maps"]
    fn remote_decision_capture_preserves_active_lease_and_conntrack_until_revocation() {
        use crate::{DecisionCaptureConfig, linux::checked};
        use vnet_core::{NetworkConfig, NetworkSpec};

        let fixture = TestRouter::new("vnet-remote-observers");
        let writer = RemoteNetworkWriter::for_poll(&fixture.network, "controller", "node").unwrap();
        assert!(
            writer
                .decision_capture_namespace_identity_for(&fixture.network)
                .is_err()
        );
        writer.clear_decision_capture().unwrap();
        assert!(!namespace_present(&fixture.router).unwrap());
        let config = NetworkConfig {
            network: NetworkSpec {
                name: fixture.network.clone(),
                cidr: "10.211.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        };
        writer.reconcile(&config, &[]).unwrap();
        writer.arm(Duration::from_secs(60)).unwrap();
        let identity = writer
            .decision_capture_namespace_identity_for(&fixture.network)
            .unwrap();
        let fingerprint = writer.enforcement_fingerprint(&config).unwrap();
        let conntrack = |args: &[&str]| {
            let command = [&["netns", "exec", &fixture.router, "conntrack"][..], args].concat();
            checked("ip", &command).unwrap().stdout
        };
        conntrack(&[
            "-I",
            "-p",
            "udp",
            "-s",
            "10.211.1.2",
            "-d",
            "10.211.1.3",
            "--sport",
            "4080",
            "--dport",
            "1234",
            "--timeout",
            "300",
        ]);
        let live = || !conntrack(&["-L", "-p", "udp"]).is_empty();
        for generation in [1, 2] {
            let capture = DecisionCaptureConfig {
                group: 7,
                generation,
            };
            writer
                .update_decision_capture(
                    &config,
                    &[],
                    &[],
                    &[],
                    Some(capture),
                    (&fingerprint, identity),
                )
                .unwrap();
            assert!(
                writer
                    .decision_capture_matches(
                        &config,
                        &[],
                        &[],
                        &[],
                        capture,
                        (&fingerprint, identity)
                    )
                    .unwrap()
            );
            let gate = writer.inspect().unwrap();
            assert!(gate.open_ipv4 && gate.open_ipv6 && live());
        }
        writer.clear_decision_capture().unwrap();
        assert!(live());
        writer.close().unwrap();
        writer.reconcile(&config, &[]).unwrap();
        let gate = writer.inspect().unwrap();
        assert!(!gate.open_ipv4 && !gate.open_ipv6 && !live());
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    fn remote_endpoint_readiness_detects_removed_endpoint_address() {
        use vnet_core::{Endpoint, EndpointAttachment, NetworkConfig, NetworkSpec, SubnetSpec};

        let fixture = TestRouter::new("vnet-remote-endpoint-ready");
        let config = NetworkConfig {
            network: NetworkSpec {
                name: fixture.network.clone(),
                cidr: "10.211.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![SubnetSpec {
                name: "guest".into(),
                cidr: "10.211.1.0/24".parse().unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        };
        let endpoint = Endpoint {
            id: "00000000000000000000000000000011".into(),
            name: "guest".into(),
            network: fixture.network.clone(),
            subnet: "guest".into(),
            address: "10.211.1.2".parse().unwrap(),
            attachment: EndpointAttachment::Namespace,
            mac: None,
            domain_uuid: None,
        };
        let writer = RemoteNetworkWriter::claim(&fixture.network, "controller", "node").unwrap();
        let endpoints = std::slice::from_ref(&endpoint);
        writer.reconcile(&config, endpoints).unwrap();
        assert!(writer.inner.endpoints_ready(endpoints).unwrap());
        assert!(
            writer
                .inner
                .endpoint_addresses_ready(&config, endpoints)
                .unwrap()
        );
        assert!(writer.endpoint_routes_ready(endpoints).unwrap());
        assert!(writer.endpoint_state_ready(&config, endpoints).unwrap());

        let namespace = super::super::endpoint_namespace(&endpoint);
        super::super::linux::checked(
            "ip",
            &["-n", &namespace, "link", "set", "dev", "eth0", "down"],
        )
        .unwrap();
        assert!(!writer.endpoint_state_ready(&config, endpoints).unwrap());
        writer.reconcile(&config, endpoints).unwrap();
        assert!(writer.endpoint_state_ready(&config, endpoints).unwrap());

        super::super::linux::checked("ip", &["-n", &namespace, "addr", "flush", "dev", "eth0"])
            .unwrap();
        assert!(
            !writer
                .inner
                .endpoint_addresses_ready(&config, endpoints)
                .unwrap()
        );
        assert!(!writer.endpoint_state_ready(&config, endpoints).unwrap());
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    fn lease_expiry_during_arm_dispatch_or_verification_closes_both_families() {
        let fixture = TestRouter::new("vnet-arm-deadline");
        let network = &fixture.network;
        let writer = RemoteNetworkWriter::claim(network, "controller-test", "node-test").unwrap();
        for expired_during in ["before_spawn", "after_spawn", "after_verification"] {
            let calls = std::cell::Cell::new(0);
            let remaining = || {
                let call = calls.get() + 1;
                calls.set(call);
                if (expired_during == "before_spawn" && call == 1)
                    || (expired_during == "after_verification" && call >= 3)
                {
                    None
                } else {
                    Some(Duration::from_secs(2))
                }
            };
            let result = if expired_during == "after_spawn" {
                writer.arm_with_hook(remaining, || Err(DataplaneError::LeaseExpired))
            } else {
                writer.arm_with_remaining(remaining)
            };
            let gate = writer.inspect().unwrap();
            assert!(matches!(result, Err(DataplaneError::LeaseExpired)));
            assert!(gate.installed && !gate.open_ipv4 && !gate.open_ipv6);
        }
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    fn command_dispatch_delay_is_subtracted_before_kernel_install() {
        let fixture = TestRouter::new("vnet-arm-delay");
        let network = &fixture.network;
        let writer = RemoteNetworkWriter::claim(network, "controller-test", "node-test").unwrap();
        let start = std::time::Instant::now();
        let remaining = || Some(Duration::from_secs(60).saturating_sub(start.elapsed()));
        let result = writer.arm_with_hook(remaining, || {
            std::thread::sleep(Duration::from_millis(100));
            Ok(())
        });
        assert!(result.is_ok(), "lease arm failed: {result:?}");
        let (_, (ttl, resolution)) = inspect_guard_expiry(&fixture.router).unwrap();
        let left = remaining().unwrap();
        assert!(ttl.checked_add(resolution).is_some_and(|ttl| ttl <= left));
        writer.close().unwrap();
    }

    #[test]
    #[ignore = "requires root and iproute2"]
    fn reopening_withdrawn_owner_keeps_router_absent() {
        let fixture = TestRouter::new("vnet-withdrawn");
        let network = &fixture.network;
        for _ in 0..2 {
            let writer =
                RemoteNetworkWriter::for_poll(network, "controller-test", "node-test").unwrap();
            assert!(!writer.router_present().unwrap());
            assert!(!writer.inspect().unwrap().installed);
            writer.close().unwrap();
            writer.remove_network(&[]).unwrap();
            assert!(!writer.router_present().unwrap());
        }
        let reopened =
            RemoteNetworkWriter::acquire(network, "controller-test", "node-test").unwrap();
        assert!(!reopened.router_present().unwrap());
    }

    #[test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    fn linux_lease_map_expires_both_families_closed() {
        let fixture = TestRouter::new("lease-expiry");
        let network = &fixture.network;
        let writer = RemoteNetworkWriter::claim(network, "controller-test", "node-test").unwrap();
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
