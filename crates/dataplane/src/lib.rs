//! Linux kernel networking backend for local v0.1 networks.
//!
//! Every network gets a private router namespace. Every endpoint gets a separate
//! namespace and a point-to-point veth into that router. Workload packets always
//! pass through the router firewall, including packets between endpoints in the
//! same subnet; the host's global forwarding settings are never changed.

#[cfg(target_os = "linux")]
use std::process::Command;
use thiserror::Error;
use vnet_core::{Endpoint, NetworkConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub component: &'static str,
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Error)]
pub enum DataplaneError {
    #[error("vNET's local dataplane is supported on Linux only")]
    Unsupported,
    #[error("network writer lock failed: {0}")]
    WriterLock(#[from] std::io::Error),
    #[error("required Linux command `{0}` was not found")]
    MissingCommand(String),
    #[error("network operation `{program} {arguments}` failed (exit {code:?}): {stderr}")]
    Command {
        program: String,
        arguments: String,
        code: Option<i32>,
        stderr: String,
    },
    #[error("invalid endpoint state: {0}")]
    InvalidEndpoint(String),
    #[error("network `{0}` has no free host address for its router")]
    NoGateway(String),
    #[error("network `{0}` has too many endpoints for the local point-to-point address pool")]
    AddressPoolExhausted(String),
    #[error("private DNS operation failed: {0}")]
    Dns(String),
    #[error(
        "enabling router forwarding failed ({activation}); restoring disabled forwarding also failed ({rollback})"
    )]
    ForwardingRollback {
        activation: Box<DataplaneError>,
        rollback: Box<DataplaneError>,
    },
    #[error(
        "disabling router forwarding failed ({disable}); installing the emergency forwarding guard also failed ({guard})"
    )]
    ForwardingQuarantine {
        disable: Box<DataplaneError>,
        guard: Box<DataplaneError>,
    },
}

#[cfg(target_os = "linux")]
#[path = "."]
mod linux {
    #[allow(
        dead_code,
        reason = "The DNS owner lifecycle consumes this transport in the following change"
    )]
    mod dns_control;
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        env, fs,
        io::{self, Write},
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        os::fd::AsRawFd,
        process::{Output, Stdio},
        str::FromStr,
        sync::{Arc, Mutex, OnceLock, RwLock, mpsc},
        thread,
        time::Duration,
    };
    use vnet_core::{PolicyAction, Protocol, address_in_subnet};
    use vnet_dns::{AuthoritativeServer, EndpointRecord, ForwardingPolicy, Fqdn, Registry};

    struct DnsInstance {
        registry: Arc<RwLock<Registry>>,
        stop: mpsc::Sender<()>,
        thread: thread::JoinHandle<()>,
    }

    static DNS_INSTANCES: OnceLock<Mutex<std::collections::HashMap<String, DnsInstance>>> =
        OnceLock::new();

    fn dns_instances() -> &'static Mutex<std::collections::HashMap<String, DnsInstance>> {
        DNS_INSTANCES.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
    }

    fn capability_mask(status: &str) -> Option<u64> {
        status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:\t"))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
    }

    fn has_capability(mask: Option<u64>, capability: u32) -> bool {
        mask.is_some_and(|mask| mask & (1u64 << capability) != 0)
    }

    fn command_path(name: &str) -> Option<String> {
        env::split_paths(&env::var_os("PATH")?).find_map(|directory| {
            let path = directory.join(name);
            path.is_file().then(|| path.display().to_string())
        })
    }

    pub fn doctor() -> Vec<Diagnostic> {
        let mut checks = Vec::new();
        for command in ["ip", "sysctl", "nft", "setpriv"] {
            match command_path(command) {
                Some(path) => checks.push(Diagnostic {
                    component: command,
                    available: true,
                    detail: path,
                }),
                None => checks.push(Diagnostic {
                    component: command,
                    available: false,
                    detail: "not found on PATH; install the required Linux networking tools".into(),
                }),
            }
        }
        let wireguard = command_path("wg");
        checks.push(Diagnostic {
            component: "wg",
            available: wireguard.is_some(),
            detail: wireguard.unwrap_or_else(|| {
                "not found; WireGuard remote overlays are not enabled in this build".into()
            }),
        });

        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let mask = capability_mask(&status);
        for (name, capability, purpose) in [
            ("CAP_NET_ADMIN", 12, "veth, routes, and firewall rules"),
            ("CAP_SYS_ADMIN", 21, "network namespace management"),
        ] {
            let available = has_capability(mask, capability);
            checks.push(Diagnostic {
                component: name,
                available,
                detail: if available {
                    format!("available for {purpose}")
                } else {
                    format!("missing; required for {purpose}")
                },
            });
        }
        checks.push(Diagnostic {
            component: "kernel",
            available: true,
            detail: fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_else(|_| "Linux kernel version unavailable".into())
                .trim()
                .to_owned(),
        });
        checks
    }

    fn hash(parts: &[&str]) -> u64 {
        let mut h = Sha256::new();
        for part in parts {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        u64::from_be_bytes(h.finalize()[..8].try_into().expect("fixed digest length"))
    }

    /// Returns the stable name of the Linux router namespace for a network.
    pub fn router_namespace_name(network: &str) -> String {
        format!("vnet-r-{:016x}", hash(&[network]))
    }

    /// All local writers use the same persistent inode, including namespace creation and removal.
    pub fn network_writer_lock(network: &str) -> io::Result<fs::File> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir = std::path::Path::new("/run/vnet-writers");
        fs::create_dir_all(dir)?;
        let st = fs::symlink_metadata(dir)?;
        if !st.is_dir() || st.uid() != 0 || st.mode() & 0o022 != 0 {
            return Err(io::Error::other("untrusted vNET writer lock directory"));
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(router_namespace_name(network)))?;
        loop {
            // The file descriptor stays open until the caller drops the guard.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(file);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn resolver_path(endpoint: &Endpoint) -> std::path::PathBuf {
        std::path::Path::new("/etc/netns")
            .join(endpoint_name(endpoint))
            .join("resolv.conf")
    }

    fn remove_resolver(endpoint: &Endpoint) -> Result<(), DataplaneError> {
        let directory = resolver_path(endpoint)
            .parent()
            .expect("resolver path always has a parent")
            .to_path_buf();
        if directory.exists() {
            fs::remove_dir_all(&directory)
                .map_err(|error| DataplaneError::Dns(error.to_string()))?;
        }
        Ok(())
    }

    fn stop_dns(network: &str) {
        let instance = dns_instances()
            .lock()
            .expect("DNS instance mutex poisoned")
            .remove(network);
        if let Some(instance) = instance {
            let _ = instance.stop.send(());
            let _ = instance.thread.join();
        }
    }

    fn dns_registry(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        dns: &vnet_core::DnsSpec,
    ) -> Result<Registry, DataplaneError> {
        let domain = dns.domain.trim_end_matches('.');
        let zone = Fqdn::parse(format!("{domain}."))
            .map_err(|error| DataplaneError::Dns(error.to_string()))?;
        let mut registry = Registry::new();
        registry
            .add_network(&config.network.name, zone, ForwardingPolicy::Disabled)
            .map_err(|error| DataplaneError::Dns(error.to_string()))?;
        for endpoint in endpoints {
            let name = Fqdn::parse(format!("{}.{domain}.", endpoint.name))
                .map_err(|error| DataplaneError::Dns(error.to_string()))?;
            let record = EndpointRecord::new(&endpoint.id, name, [endpoint.address])
                .map_err(|error| DataplaneError::Dns(error.to_string()))?;
            registry
                .add_endpoint(&config.network.name, record)
                .map_err(|error| DataplaneError::Dns(error.to_string()))?;
        }
        Ok(registry)
    }

    fn start_dns_thread(
        router: String,
        network: String,
        bind: SocketAddr,
        registry: Arc<RwLock<Registry>>,
    ) -> Result<DnsInstance, DataplaneError> {
        let (stop_tx, stop_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread_registry = Arc::clone(&registry);
        let thread = thread::Builder::new()
            .name(format!("vnet-dns-{network}"))
            .spawn(move || {
                let result = (|| -> Result<(), String> {
                    let namespace = fs::File::open(format!("/var/run/netns/{router}"))
                        .map_err(|error| error.to_string())?;
                    // SAFETY: this is a dedicated OS thread created solely for this
                    // network's DNS server; it never returns to a shared Tokio pool.
                    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                        return Err(io::Error::last_os_error().to_string());
                    }
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|error| error.to_string())?;
                    let started = ready_tx.clone();
                    runtime.block_on(async move {
                        let server = AuthoritativeServer::bind(bind, thread_registry, network)
                            .await
                            .map_err(|error| error.to_string())?;
                        let _ = started.send(Ok(()));
                        loop {
                            match stop_rx.try_recv() {
                                Ok(()) | Err(mpsc::TryRecvError::Disconnected) => break,
                                Err(mpsc::TryRecvError::Empty) => {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                        server.shutdown().await;
                        Ok(())
                    })
                })();
                if let Err(error) = result {
                    let _ = ready_tx.send(Err(error));
                }
            })
            .map_err(|error| DataplaneError::Dns(error.to_string()))?;
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok(DnsInstance {
                registry,
                stop: stop_tx,
                thread,
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(DataplaneError::Dns(error))
            }
            Err(error) => {
                let _ = stop_tx.send(());
                let _ = thread.join();
                Err(DataplaneError::Dns(format!(
                    "DNS startup timed out: {error}"
                )))
            }
        }
    }

    fn reconcile_dns(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        router: &str,
        registry: Option<Registry>,
    ) -> Result<(), DataplaneError> {
        let Some(registry) = registry else {
            stop_dns(&config.network.name);
            for endpoint in endpoints {
                remove_resolver(endpoint)?;
            }
            return Ok(());
        };
        let mut instances = dns_instances().lock().expect("DNS instance mutex poisoned");
        if let Some(instance) = instances.get(&config.network.name) {
            *instance
                .registry
                .write()
                .map_err(|_| DataplaneError::Dns("registry lock poisoned".into()))? = registry;
        } else {
            let registry = Arc::new(RwLock::new(registry));
            let bind = match config.network.cidr.addr() {
                IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
                IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 53),
            };
            let instance = start_dns_thread(
                router.into(),
                config.network.name.clone(),
                bind,
                Arc::clone(&registry),
            )?;
            instances.insert(config.network.name.clone(), instance);
        }
        drop(instances);
        for endpoint in endpoints {
            let (resolver, _, _) = transit_pair(endpoint)?;
            let path = resolver_path(endpoint);
            fs::create_dir_all(path.parent().expect("resolver path has parent"))
                .map_err(|error| DataplaneError::Dns(error.to_string()))?;
            fs::write(
                path,
                format!("nameserver {resolver}\noptions attempts:1 timeout:1\n"),
            )
            .map_err(|error| DataplaneError::Dns(error.to_string()))?;
        }
        Ok(())
    }

    fn endpoint_name(endpoint: &Endpoint) -> String {
        format!("vnet-e-{:016x}", hash(&[&endpoint.network, &endpoint.name]))
    }

    fn router_if(endpoint: &Endpoint) -> String {
        format!(
            "r{:012x}",
            hash(&[&endpoint.network, &endpoint.name]) & 0x0000_ffff_ffff_ffff
        )
    }

    fn host_if(endpoint: &Endpoint) -> String {
        format!(
            "h{:012x}",
            hash(&[&endpoint.network, &endpoint.name]) & 0x0000_ffff_ffff_ffff
        )
    }

    fn peer_if(endpoint: &Endpoint) -> String {
        format!(
            "p{:012x}",
            hash(&[&endpoint.network, &endpoint.name]) & 0x0000_ffff_ffff_ffff
        )
    }

    fn checked(program: &str, args: &[&str]) -> Result<Output, DataplaneError> {
        let output = Command::new(program).args(args).output().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DataplaneError::MissingCommand(program.into())
            } else {
                DataplaneError::Command {
                    program: program.into(),
                    arguments: args.join(" "),
                    code: None,
                    stderr: e.to_string(),
                }
            }
        })?;
        if !output.status.success() {
            return Err(DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().into(),
            });
        }
        Ok(output)
    }

    fn checked_stdin(program: &str, args: &[&str], input: &str) -> Result<Output, DataplaneError> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    DataplaneError::MissingCommand(program.into())
                } else {
                    DataplaneError::Command {
                        program: program.into(),
                        arguments: args.join(" "),
                        code: None,
                        stderr: e.to_string(),
                    }
                }
            })?;
        child
            .stdin
            .as_mut()
            .expect("stdin was piped")
            .write_all(input.as_bytes())
            .map_err(|e| DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: None,
                stderr: e.to_string(),
            })?;
        let output = child
            .wait_with_output()
            .map_err(|e| DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: None,
                stderr: e.to_string(),
            })?;
        if !output.status.success() {
            return Err(DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().into(),
            });
        }
        Ok(output)
    }

    fn ns_exists(name: &str) -> bool {
        Command::new("ip")
            .args(["netns", "list"])
            .output()
            .ok()
            .is_some_and(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some(name))
            })
    }

    fn link_exists(namespace: Option<&str>, name: &str) -> bool {
        let output = match namespace {
            Some(ns) => Command::new("ip")
                .args(["-n", ns, "link", "show", "dev", name])
                .output(),
            None => Command::new("ip")
                .args(["link", "show", "dev", name])
                .output(),
        };
        output.is_ok_and(|o| o.status.success())
    }

    fn remove_link(namespace: Option<&str>, name: &str) -> Result<(), DataplaneError> {
        if !link_exists(namespace, name) {
            return Ok(());
        }
        let result = match namespace {
            Some(ns) => checked("ip", &["-n", ns, "link", "del", "dev", name]),
            None => checked("ip", &["link", "del", "dev", name]),
        };
        if let Err(error) = result
            && link_exists(namespace, name)
        {
            return Err(error);
        }
        Ok(())
    }

    fn ensure_namespace(name: &str) -> Result<(), DataplaneError> {
        if !ns_exists(name) {
            checked("ip", &["netns", "add", name])?;
        }
        checked("ip", &["-n", name, "link", "set", "lo", "up"])?;
        Ok(())
    }

    fn transit_pair(endpoint: &Endpoint) -> Result<(IpAddr, IpAddr, u8), DataplaneError> {
        let slot = hash(&[&endpoint.id]);
        match endpoint.address {
            IpAddr::V4(_) => {
                // 169.254.0.0/16 is isolated inside each router namespace. Use
                // one stable /31 per endpoint so deleting peers never renumbers.
                let base = u32::from(std::net::Ipv4Addr::new(169, 254, 0, 0));
                let offset = ((slot % 32768) * 2) as u32;
                let router = IpAddr::V4((base + offset + 1).into());
                let peer = IpAddr::V4((base + offset).into());
                Ok((router, peer, 31))
            }
            IpAddr::V6(_) => {
                // Unique locally-scoped /127 links for IPv6-only networks.
                let base = u128::from(
                    std::net::Ipv6Addr::from_str("fd42:6b18:0:ffff::")
                        .expect("constant IPv6 address"),
                );
                let offset = u128::from(slot) * 2;
                let router = IpAddr::V6((base + offset).into());
                let peer = IpAddr::V6((base + offset + 1).into());
                Ok((router, peer, 127))
            }
        }
    }

    fn address_cidr(address: IpAddr, prefix: u8) -> String {
        format!("{address}/{prefix}")
    }

    fn replace_address(
        namespace: &str,
        address: IpAddr,
        prefix: u8,
        dev: &str,
    ) -> Result<(), DataplaneError> {
        let cidr = address_cidr(address, prefix);
        let mut args = vec!["-n", namespace, "addr", "replace", &cidr, "dev", dev];
        // The point-to-point addresses are allocated deterministically; disabling
        // DAD lets routes be installed during the same reconciliation pass.
        if address.is_ipv6() {
            args.push("nodad");
        }
        checked("ip", &args)?;
        Ok(())
    }

    fn ensure_link(
        endpoint: &Endpoint,
        router: &str,
        network: ipnet::IpNet,
    ) -> Result<(), DataplaneError> {
        let host = host_if(endpoint);
        let peer = peer_if(endpoint);
        let rif = router_if(endpoint);
        let ens = endpoint_name(endpoint);
        let router_link = link_exists(Some(router), &rif);
        let endpoint_link = link_exists(Some(&ens), "eth0");
        let host_link = link_exists(None, &host);
        if router_link != endpoint_link || host_link {
            // A process may stop between veth creation and moving both ends to
            // their namespaces. Discard the partial pair so a later revision
            // can recreate it from the persisted desired state.
            remove_link(Some(&ens), "eth0")?;
            remove_link(Some(router), &rif)?;
            remove_link(None, &host)?;
        }
        if !link_exists(Some(router), &rif) && !link_exists(Some(&ens), "eth0") {
            checked(
                "ip",
                &["link", "add", &host, "type", "veth", "peer", "name", &peer],
            )?;
            checked("ip", &["link", "set", &host, "netns", router])?;
            checked("ip", &["link", "set", &peer, "netns", &ens])?;
            checked("ip", &["-n", router, "link", "set", &host, "name", &rif])?;
            checked("ip", &["-n", &ens, "link", "set", &peer, "name", "eth0"])?;
        }
        if !link_exists(Some(router), &rif) || !link_exists(Some(&ens), "eth0") {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "partial or inconsistent veth for {}",
                endpoint.name
            )));
        }
        let (router_transit, endpoint_transit, transit_prefix) = transit_pair(endpoint)?;
        let endpoint_prefix = if endpoint.address.is_ipv4() { 32 } else { 128 };
        checked("ip", &["-n", router, "link", "set", &rif, "up"])?;
        replace_address(router, router_transit, transit_prefix, &rif)?;
        checked(
            "ip",
            &[
                "-n",
                router,
                "route",
                "replace",
                &address_cidr(endpoint.address, endpoint_prefix),
                "dev",
                &rif,
            ],
        )?;
        checked("ip", &["-n", &ens, "link", "set", "eth0", "up"])?;
        replace_address(&ens, endpoint_transit, transit_prefix, "eth0")?;
        replace_address(&ens, endpoint.address, endpoint_prefix, "eth0")?;
        checked(
            "ip",
            &[
                "-n",
                &ens,
                "route",
                "replace",
                &network.to_string(),
                "via",
                &router_transit.to_string(),
                "dev",
                "eth0",
                "src",
                &endpoint.address.to_string(),
            ],
        )?;
        Ok(())
    }

    fn nft_quote(value: &str) -> String {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn append_policy_rules(
        rules: &mut Vec<String>,
        config: &NetworkConfig,
        action: &PolicyAction,
        state: &str,
    ) {
        for policy in config
            .policies
            .iter()
            .filter(|p| std::mem::discriminant(&p.action) == std::mem::discriminant(action))
        {
            let Some(source) = config.subnets.iter().find(|s| s.name == policy.source) else {
                continue;
            };
            let Some(destination) = config.subnets.iter().find(|s| s.name == policy.destination)
            else {
                continue;
            };
            let source_v4 = matches!(source.cidr, ipnet::IpNet::V4(_));
            let destination_v4 = matches!(destination.cidr, ipnet::IpNet::V4(_));
            if source_v4 != destination_v4 {
                continue;
            }
            let fam = if source_v4 { "ip" } else { "ip6" };
            let base = format!(
                "{fam} saddr {} {fam} daddr {}",
                source.cidr, destination.cidr
            );
            let (proto_match, proto_ct) = match policy.protocol {
                Protocol::Tcp => (Some("tcp"), Some("tcp")),
                Protocol::Udp => (Some("udp"), Some("udp")),
                Protocol::Icmp if source_v4 => (Some("ip protocol icmp"), Some("icmp")),
                Protocol::Icmp => (Some("meta l4proto ipv6-icmp"), Some("ipv6-icmp")),
                Protocol::Any => (None, None),
            };
            let mut selector = base;
            if let Some(proto_match) = proto_match {
                selector.push_str(&format!(" {proto_match}"));
            }
            if !policy.ports.is_empty() {
                selector.push_str(&format!(
                    " dport {{ {} }}",
                    policy
                        .ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if state == "new" {
                selector = format!("ct state new {selector}");
            }
            rules.push(format!(
                "add rule inet vnet forward {selector} {} comment {}",
                if matches!(action, PolicyAction::Deny) {
                    "drop"
                } else {
                    "accept"
                },
                nft_quote(&format!("policy:{}", policy.name))
            ));
            if matches!(action, PolicyAction::Allow) {
                let mut established = format!(
                    "ct state established ct direction original ct original {fam} saddr {} ct original {fam} daddr {}",
                    source.cidr, destination.cidr
                );
                if let Some(proto_ct) = proto_ct {
                    established.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if !policy.ports.is_empty() {
                    established.push_str(&format!(
                        " ct original proto-dst {{ {} }}",
                        policy
                            .ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                rules.push(format!(
                    "add rule inet vnet forward {established} accept comment {}",
                    nft_quote(&format!("policy:{}:established", policy.name))
                ));
                let mut response = format!(
                    "ct state established ct direction reply ct original {fam} saddr {} ct original {fam} daddr {}",
                    source.cidr, destination.cidr
                );
                if let Some(proto_ct) = proto_ct {
                    response.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if !policy.ports.is_empty() {
                    response.push_str(&format!(
                        " ct original proto-dst {{ {} }}",
                        policy
                            .ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                rules.push(format!(
                    "add rule inet vnet forward {response} accept comment {}",
                    nft_quote(&format!("policy:{}:reply", policy.name))
                ));
                let mut related = format!(
                    "ct state related ct direction reply ct original {fam} saddr {} ct original {fam} daddr {}",
                    source.cidr, destination.cidr
                );
                if let Some(proto_ct) = proto_ct {
                    related.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if !policy.ports.is_empty() {
                    related.push_str(&format!(
                        " ct original proto-dst {{ {} }}",
                        policy
                            .ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                rules.push(format!(
                    "add rule inet vnet forward {related} accept comment {}",
                    nft_quote(&format!("policy:{}:related", policy.name))
                ));
            }
        }
    }

    const CLEAR_FORWARDING_GUARD: &str =
        "add table inet vnet_quarantine\ndelete table inet vnet_quarantine\n";

    fn firewall(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        router: &str,
    ) -> Result<(), DataplaneError> {
        // Rebuild the dedicated table in one nft transaction. Merely flushing
        // rules would preserve incorrect hooks and default policies after drift.
        // Clear any emergency guard in the same transaction that installs the
        // policy. Both forwarding sysctls are already disabled here.
        let mut script = String::from(CLEAR_FORWARDING_GUARD);
        script.push_str("add table inet vnet\ndelete table inet vnet\nadd table inet vnet\n");
        script.push_str("add chain inet vnet ingress { type filter hook prerouting priority raw; policy accept; }\n");
        script.push_str("add chain inet vnet forward { type filter hook forward priority filter; policy drop; }\n");
        script.push_str(
            "add chain inet vnet input { type filter hook input priority filter; policy drop; }\n",
        );
        script.push_str("add rule inet vnet input icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept comment \"vnet IPv6 neighbor discovery\"\n");
        if config.dns.as_ref().is_some_and(|dns| dns.enabled) {
            for endpoint in endpoints {
                let rif = nft_quote(&router_if(endpoint));
                script.push_str(&format!(
                    "add rule inet vnet input iifname {rif} udp dport 53 accept comment \"vnet private DNS UDP\"\n"
                ));
                script.push_str(&format!(
                    "add rule inet vnet input iifname {rif} tcp dport 53 accept comment \"vnet private DNS TCP\"\n"
                ));
            }
        }
        for endpoint in endpoints {
            let rif = nft_quote(&router_if(endpoint));
            if endpoint.address.is_ipv4() {
                let (_, transit, _) = transit_pair(endpoint)?;
                script.push_str(&format!("add rule inet vnet ingress iifname {rif} ip saddr != {} ip saddr != {transit} drop comment \"vnet anti-spoof\"\n", endpoint.address));
            } else {
                let (_, transit, _) = transit_pair(endpoint)?;
                script.push_str(&format!("add rule inet vnet ingress iifname {rif} ip6 saddr != {} ip6 saddr != {transit} ip6 saddr != fe80::/10 ip6 saddr != :: drop comment \"vnet anti-spoof\"\n", endpoint.address));
            }
        }
        // Explicit denies are evaluated before all allows. The chain's drop policy
        // denies unmatched traffic. Replies match the original authorized tuple,
        // so deleting an allow rule also blocks replies on existing flows.
        let mut policy_rules = Vec::new();
        append_policy_rules(&mut policy_rules, config, &PolicyAction::Deny, "");
        append_policy_rules(&mut policy_rules, config, &PolicyAction::Allow, "new");
        for rule in policy_rules {
            script.push_str(&rule);
            script.push('\n');
        }
        checked_stdin("ip", &["netns", "exec", router, "nft", "-f", "-"], &script)?;
        Ok(())
    }

    fn validate_endpoints(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<(), DataplaneError> {
        use std::collections::HashSet;
        let mut names = HashSet::new();
        let mut addresses = HashSet::new();
        let mut transit_addresses = HashSet::new();
        for endpoint in endpoints {
            vnet_core::validate_name(&endpoint.name)
                .map_err(|error| DataplaneError::InvalidEndpoint(error.to_string()))?;
            if endpoint.id.is_empty() {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "missing ID for {}",
                    endpoint.name
                )));
            }
            if !names.insert(&endpoint.name) {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "duplicate endpoint name {}",
                    endpoint.name
                )));
            }
            if !addresses.insert(endpoint.address) {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "duplicate endpoint address {}",
                    endpoint.address
                )));
            }
            if endpoint.network != config.network.name {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "{} belongs to network {}, not {}",
                    endpoint.name, endpoint.network, config.network.name
                )));
            }
            let subnet = config
                .subnets
                .iter()
                .find(|s| s.name == endpoint.subnet)
                .ok_or_else(|| {
                    DataplaneError::InvalidEndpoint(format!("unknown subnet {}", endpoint.subnet))
                })?;
            let (router_transit, _, _) = transit_pair(endpoint)?;
            address_in_subnet(endpoint.address, subnet.cidr)
                .map_err(|e| DataplaneError::InvalidEndpoint(e.to_string()))?;
            if !transit_addresses.insert(router_transit) {
                return Err(DataplaneError::AddressPoolExhausted(
                    config.network.name.clone(),
                ));
            }
        }
        Ok(())
    }

    fn set_forwarding(router: &str, enabled: bool) -> Result<(), DataplaneError> {
        let value = u8::from(enabled);
        checked(
            "ip",
            &[
                "netns",
                "exec",
                router,
                "sysctl",
                "-q",
                "-w",
                &format!("net.ipv4.ip_forward={value}"),
                &format!("net.ipv6.conf.all.forwarding={value}"),
            ],
        )?;
        Ok(())
    }

    fn disable_forwarding(router: &str) -> Result<(), DataplaneError> {
        let Err(disable) = set_forwarding(router, false) else {
            return Ok(());
        };
        // A rejected sysctl can leave one or both families live. Keep existing
        // policy intact and quarantine routed traffic through a separate hook.
        let script = format!(
            "{CLEAR_FORWARDING_GUARD}add table inet vnet_quarantine\nadd chain inet vnet_quarantine forward {{ type filter hook forward priority filter; policy drop; }}\n"
        );
        match checked_stdin("ip", &["netns", "exec", router, "nft", "-f", "-"], &script) {
            Ok(_) => Err(disable),
            Err(guard) => Err(DataplaneError::ForwardingQuarantine {
                disable: Box::new(disable),
                guard: Box::new(guard),
            }),
        }
    }

    pub fn reconcile(config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<(), DataplaneError> {
        vnet_core::validate_config(config)
            .map_err(|e| DataplaneError::InvalidEndpoint(e.to_string()))?;
        validate_endpoints(config, endpoints)?;
        let registry = config
            .dns
            .as_ref()
            .filter(|dns| dns.enabled)
            .map(|dns| dns_registry(config, endpoints, dns))
            .transpose()?;
        let _lock = network_writer_lock(&config.network.name)?;
        let router = router_namespace_name(&config.network.name);
        ensure_namespace(&router)?;
        disable_forwarding(&router)?;
        firewall(config, endpoints, &router)?;
        for endpoint in endpoints {
            ensure_namespace(&endpoint_name(endpoint))?;
            ensure_link(endpoint, &router, config.network.cidr)?;
        }
        reconcile_dns(config, endpoints, &router, registry)?;
        if let Err(activation) = set_forwarding(&router, true) {
            // sysctl may have written one address family before returning an error.
            return match disable_forwarding(&router) {
                Ok(()) => Err(activation),
                Err(rollback) => Err(DataplaneError::ForwardingRollback {
                    activation: Box::new(activation),
                    rollback: Box::new(rollback),
                }),
            };
        }
        Ok(())
    }

    pub fn remove_endpoint(endpoint: &Endpoint) -> Result<(), DataplaneError> {
        let _lock = network_writer_lock(&endpoint.network)?;
        remove_endpoint_locked(endpoint)
    }

    fn remove_endpoint_locked(endpoint: &Endpoint) -> Result<(), DataplaneError> {
        remove_resolver(endpoint)?;
        let ns = endpoint_name(endpoint);
        if ns_exists(&ns) {
            checked("ip", &["netns", "del", &ns])?;
        }
        let router = router_namespace_name(&endpoint.network);
        let rif = router_if(endpoint);
        if ns_exists(&router) {
            remove_link(Some(&router), &rif)?;
        }
        Ok(())
    }

    pub fn remove_network(network: &str, endpoints: &[Endpoint]) -> Result<(), DataplaneError> {
        let _lock = network_writer_lock(network)?;
        if let Some(foreign) = endpoints.iter().find(|e| e.network != network) {
            return Err(DataplaneError::InvalidEndpoint(foreign.name.clone()));
        }
        stop_dns(network);
        for endpoint in endpoints {
            remove_endpoint_locked(endpoint)?;
        }
        let router = router_namespace_name(network);
        if ns_exists(&router) {
            checked("ip", &["netns", "del", &router])?;
        }
        Ok(())
    }

    pub fn endpoint_namespace(endpoint: &Endpoint) -> String {
        endpoint_name(endpoint)
    }

    pub fn run_in_endpoint(endpoint: &Endpoint, command: &[String]) -> Result<i32, DataplaneError> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
        use signal_hook::iterator::Signals;
        use std::{
            io::IsTerminal,
            os::unix::process::{CommandExt, ExitStatusExt},
        };

        if command.is_empty() {
            return Err(DataplaneError::InvalidEndpoint(
                "missing workload command".into(),
            ));
        }
        let ns = endpoint_name(endpoint);
        let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP, SIGQUIT]).map_err(|e| {
            DataplaneError::Command {
                program: "signal handler".into(),
                arguments: "register workload shutdown signals".into(),
                code: None,
                stderr: e.to_string(),
            }
        })?;
        let signal_handle = signals.handle();
        let mut process = Command::new("ip");
        process.args([
            "netns",
            "exec",
            &ns,
            "setpriv",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
        ]);
        process.args(command);
        // Keep interactive workloads in the caller's foreground group so they
        // retain normal terminal behavior. Noninteractive workloads get their
        // own process group so shutdown signals also reach child processes.
        if !std::io::stdin().is_terminal() {
            process.process_group(0);
        }
        let mut child = process.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DataplaneError::MissingCommand("ip or setpriv".into())
            } else {
                DataplaneError::Command {
                    program: "ip netns exec".into(),
                    arguments: command.join(" "),
                    code: None,
                    stderr: e.to_string(),
                }
            }
        })?;
        let child_pid = child.id() as libc::pid_t;
        let group_signals = !std::io::stdin().is_terminal();
        let signal_thread = std::thread::spawn(move || {
            for signal in signals.forever() {
                let target = if group_signals { -child_pid } else { child_pid };
                // SAFETY: the PID is the child process created immediately above;
                // a failed kill simply means it exited before the signal arrived.
                unsafe {
                    libc::kill(target, signal);
                }
            }
        });
        let status = child.wait().map_err(|e| DataplaneError::Command {
            program: "ip netns exec".into(),
            arguments: command.join(" "),
            code: None,
            stderr: e.to_string(),
        })?;
        signal_handle.close();
        let _ = signal_thread.join();
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ipnet::IpNet;
        use std::{net::IpAddr, str::FromStr};
        use vnet_core::{NetworkSpec, SubnetSpec};

        fn fixture(network: String) -> (NetworkConfig, Endpoint) {
            let config = NetworkConfig {
                network: NetworkSpec {
                    name: network.clone(),
                    cidr: IpNet::from_str("10.211.0.0/16").unwrap(),
                    default_policy: "deny".into(),
                    encryption: "wireguard".into(),
                },
                subnets: vec![SubnetSpec {
                    name: "workload".into(),
                    cidr: IpNet::from_str("10.211.1.0/24").unwrap(),
                }],
                policies: vec![],
                dns: None,
                gateway: None,
            };
            let endpoint = Endpoint {
                id: "recovery-endpoint".into(),
                network: network.clone(),
                subnet: "workload".into(),
                name: "worker".into(),
                address: IpAddr::from_str("10.211.1.2").unwrap(),
            };
            (config, endpoint)
        }

        fn forwarding(namespace: Option<&str>) -> String {
            let args = [
                "sysctl",
                "-n",
                "net.ipv4.ip_forward",
                "net.ipv6.conf.all.forwarding",
            ];
            let output = match namespace {
                Some(ns) => checked("ip", &[&["netns", "exec", ns][..], &args].concat()),
                None => checked(args[0], &args[1..]),
            }
            .unwrap();
            String::from_utf8(output.stdout).unwrap()
        }

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn linux_backend_quarantines_on_staging_and_activation_failures() {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            const CASE: &str = "VNET_TEST_STAGE_FAILURE";
            if let Some(fault) = env::var_os(CASE) {
                let (config, endpoint) = fixture(format!("stage-{}", std::process::id()));
                let router = router_namespace_name(&config.network.name);
                let endpoints = std::slice::from_ref(&endpoint);
                let root_before = forwarding(None);
                ensure_namespace(&router).unwrap();
                // Start with both protocols forwarding to cover a previously active router.
                let setup_sysctl = if fault == "sysctl" || fault == "disable" {
                    env::var("VNET_TEST_REAL_TOOL").unwrap()
                } else {
                    "sysctl".into()
                };
                checked(
                    "ip",
                    &[
                        "netns",
                        "exec",
                        &router,
                        &setup_sysctl,
                        "-qw",
                        "net.ipv4.ip_forward=1",
                        "net.ipv6.conf.all.forwarding=1",
                    ],
                )
                .unwrap();
                let error = reconcile(&config, endpoints).unwrap_err().to_string();
                let router_after = forwarding(Some(&router));
                let root_after = forwarding(None);
                let endpoint_exists = ns_exists(&endpoint_name(&endpoint));
                let guard = if fault == "disable" {
                    Command::new("ip")
                        .args([
                            "netns",
                            "exec",
                            &router,
                            "nft",
                            "list",
                            "chain",
                            "inet",
                            "vnet_quarantine",
                            "forward",
                        ])
                        .output()
                        .unwrap()
                        .stdout
                } else {
                    Vec::new()
                };
                if fault == "disable" {
                    // The injector affects only this child process. Restore its
                    // real sysctl so the same router can recover on retry.
                    let shim = env::split_paths(&env::var_os("PATH").unwrap())
                        .next()
                        .unwrap()
                        .join("sysctl");
                    fs::write(&shim, "#!/bin/sh\nexec \"$VNET_TEST_REAL_TOOL\" \"$@\"\n").unwrap();
                    reconcile(&config, endpoints).unwrap();
                    let tables =
                        checked("ip", &["netns", "exec", &router, "nft", "list", "tables"])
                            .unwrap();
                    assert!(
                        !String::from_utf8(tables.stdout)
                            .unwrap()
                            .contains("vnet_quarantine")
                    );
                    assert_eq!(forwarding(Some(&router)), "1\n1\n");
                }
                remove_network(&config.network.name, endpoints).unwrap();
                assert!(error.contains("injected"), "{error}");
                assert_eq!(root_after, root_before);
                if fault == "disable" {
                    assert_eq!(router_after, "0\n1\n", "fixture must leave IPv6 enabled");
                    let rules = String::from_utf8(guard).unwrap();
                    assert!(
                        rules.contains("hook forward priority filter; policy drop;")
                            && !rules.contains(" accept"),
                        "partial disable must install a forwarding guard: {rules}"
                    );
                    assert!(!endpoint_exists);
                } else {
                    assert_eq!(
                        router_after, "0\n0\n",
                        "forwarding survived {fault:?} failure"
                    );
                }
                if fault == "nft" {
                    assert!(
                        !endpoint_exists,
                        "endpoint created before firewall installation"
                    );
                }
                return;
            }
            let dir = env::temp_dir().join(format!("vnet-stage-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let path = env::join_paths(
                std::iter::once(dir.clone()).chain(env::split_paths(&env::var_os("PATH").unwrap())),
            )
            .unwrap();
            for (program, script) in [
                (
                    "disable",
                    r#"#!/bin/sh
for arg do
    if [ "$arg" = 'net.ipv6.conf.all.forwarding=0' ]; then
        "$VNET_TEST_REAL_TOOL" -qw net.ipv4.ip_forward=0 || exit 2
        echo injected >&2
        exit 1
    fi
done
exec "$VNET_TEST_REAL_TOOL" "$@"
"#,
                ),
                (
                    "nft",
                    "#!/bin/sh\nif [ \"$1\" = '-f' ]; then cat >/dev/null; echo injected >&2; exit 1; fi\nexec \"$VNET_TEST_REAL_TOOL\" \"$@\"\n",
                ),
                (
                    "ip",
                    "#!/bin/sh\nif [ \"$1 $2\" = 'link add' ]; then echo injected >&2; exit 1; fi\nexec \"$VNET_TEST_REAL_TOOL\" \"$@\"\n",
                ),
                (
                    "sysctl",
                    r#"#!/bin/sh
for arg do
    if [ "$arg" = 'net.ipv6.conf.all.forwarding=1' ]; then
        "$VNET_TEST_REAL_TOOL" -qw net.ipv4.ip_forward=1 || exit 2
        echo injected >&2
        exit 1
    fi
done
exec "$VNET_TEST_REAL_TOOL" "$@"
"#,
                ),
            ] {
                let tool = if program == "disable" {
                    "sysctl"
                } else {
                    program
                };
                let shim = dir.join(tool);
                fs::write(&shim, script).unwrap();
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
                let result = Command::new(env::current_exe().unwrap())
                    .args([
                        "--ignored",
                        "--exact",
                        "linux::tests::linux_backend_quarantines_on_staging_and_activation_failures",
                    ])
                    .env("PATH", &path)
                    .env("VNET_TEST_REAL_TOOL", command_path(tool).unwrap())
                    .env(CASE, program)
                    .status()
                    .unwrap();
                fs::remove_file(shim).unwrap();
                if !result.success() {
                    fs::remove_dir(&dir).unwrap();
                    panic!("{program} failure regression failed");
                }
            }
            fs::remove_dir(dir).unwrap();
        }

        #[test]
        fn rejects_oversized_endpoint_dns_name_before_dataplane_operations() {
            let (mut config, mut endpoint) =
                fixture(format!("dns-preflight-{}", std::process::id()));
            let label = "a".repeat(63);
            config.dns = Some(vnet_core::DnsSpec {
                enabled: true,
                domain: [label.as_str(); 3].join("."),
            });
            endpoint.name = label;
            vnet_core::validate_config(&config).unwrap();
            vnet_core::validate_name(&endpoint.name).unwrap();
            let error = reconcile(&config, std::slice::from_ref(&endpoint)).unwrap_err();
            assert!(matches!(error, DataplaneError::Dns(_)), "{error}");
            assert!(
                !std::path::Path::new("/run/netns")
                    .join(router_namespace_name(&config.network.name))
                    .exists()
            );
        }

        #[test]
        fn rejects_conflicting_and_invalid_endpoint_identities() {
            let (config, first) = fixture("validation".into());
            let second = Endpoint {
                id: "second-id".into(),
                name: "second".into(),
                address: "10.211.1.3".parse().unwrap(),
                ..first.clone()
            };
            for invalid in [
                Endpoint {
                    name: first.name.clone(),
                    ..second.clone()
                },
                Endpoint {
                    address: first.address,
                    ..second.clone()
                },
                Endpoint {
                    id: String::new(),
                    ..second.clone()
                },
                Endpoint {
                    name: "bad_name".into(),
                    ..second.clone()
                },
                Endpoint {
                    subnet: "missing".into(),
                    ..second.clone()
                },
                Endpoint {
                    network: "other".into(),
                    ..second.clone()
                },
                Endpoint {
                    id: first.id.clone(),
                    ..second
                },
            ] {
                assert!(
                    validate_endpoints(&config, &[first.clone(), invalid.clone()]).is_err(),
                    "accepted conflicting or invalid endpoint {invalid:?}"
                );
            }
        }

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn linux_backend_rejects_invalid_endpoint_before_namespace_creation() {
            let (config, valid) = fixture(format!("preflight-{}", std::process::id()));
            let mut invalid = valid.clone();
            invalid.name = "second".into();
            invalid.id = "second-endpoint".into();
            invalid.address = "10.212.1.2".parse().unwrap();
            let endpoints = [valid, invalid];
            let error = reconcile(&config, &endpoints).unwrap_err();
            let router_exists = ns_exists(&router_namespace_name(&config.network.name));
            let any_endpoint = endpoints.iter().any(|e| ns_exists(&endpoint_name(e)));
            remove_network(&config.network.name, &endpoints).unwrap();
            assert!(matches!(error, DataplaneError::InvalidEndpoint(_)));
            assert!(
                !router_exists && !any_endpoint,
                "partially deployed invalid revision"
            );
        }

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn linux_backend_restores_firewall_base_chains_before_forwarding() {
            let (config, _) = fixture(format!("partial-firewall-{}", std::process::id()));
            let router = router_namespace_name(&config.network.name);
            ensure_namespace(&router).unwrap();
            let nft = ["netns", "exec", &router, "nft", "-f", "-"];
            checked_stdin("ip", &nft, "add table inet vnet\nadd chain inet vnet ingress\nadd chain inet vnet input\nadd chain inet vnet forward\n").unwrap();
            let result = reconcile(&config, &[]);
            let rules = checked(
                "ip",
                &[
                    "netns", "exec", &router, "nft", "list", "table", "inet", "vnet",
                ],
            )
            .unwrap();
            let state = forwarding(Some(&router));
            remove_network(&config.network.name, &[]).unwrap();
            result.unwrap();
            let rules = String::from_utf8(rules.stdout).unwrap();
            assert!(
                rules.contains("hook forward priority filter; policy drop;"),
                "{rules}"
            );
            assert!(
                rules.contains("hook input priority filter; policy drop;"),
                "{rules}"
            );
            assert_eq!(state, "1\n1\n");
        }

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn linux_backend_repairs_a_partial_endpoint_link_after_restart() {
            let network = format!("recovery-{}", std::process::id());
            let (config, endpoint) = fixture(network.clone());
            let router = router_namespace_name(&network);
            let rif = router_if(&endpoint);
            let ens = endpoint_name(&endpoint);

            reconcile(&config, std::slice::from_ref(&endpoint)).unwrap();
            checked("ip", &["-n", &router, "link", "set", &rif, "netns", "1"]).unwrap();
            assert!(!link_exists(Some(&router), &rif));
            assert!(link_exists(Some(&ens), "eth0"));

            let recovery = reconcile(&config, std::slice::from_ref(&endpoint));
            let repaired = link_exists(Some(&router), &rif)
                && link_exists(Some(&ens), "eth0")
                && recovery.is_ok();
            remove_network(&network, std::slice::from_ref(&endpoint)).unwrap();
            assert!(
                repaired,
                "partial veth state was not repaired: {recovery:?}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::remove_network;
#[cfg(target_os = "linux")]
pub use linux::{
    doctor, endpoint_namespace, network_writer_lock, reconcile, remove_endpoint,
    router_namespace_name, run_in_endpoint,
};

#[cfg(not(target_os = "linux"))]
pub fn doctor() -> Vec<Diagnostic> {
    vec![Diagnostic {
        component: "Linux dataplane",
        available: false,
        detail: "local network operations require Linux or WSL2".into(),
    }]
}

#[cfg(not(target_os = "linux"))]
pub fn reconcile(_: &NetworkConfig, _: &[Endpoint]) -> Result<(), DataplaneError> {
    Err(DataplaneError::Unsupported)
}
#[cfg(not(target_os = "linux"))]
pub fn remove_endpoint(_: &Endpoint) -> Result<(), DataplaneError> {
    Err(DataplaneError::Unsupported)
}
#[cfg(not(target_os = "linux"))]
pub fn remove_network(_: &str, _: &[Endpoint]) -> Result<(), DataplaneError> {
    Err(DataplaneError::Unsupported)
}
#[cfg(not(target_os = "linux"))]
pub fn endpoint_namespace(_: &Endpoint) -> String {
    String::new()
}
#[cfg(not(target_os = "linux"))]
pub fn run_in_endpoint(_: &Endpoint, _: &[String]) -> Result<i32, DataplaneError> {
    Err(DataplaneError::Unsupported)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::router_namespace_name;

    #[test]
    fn router_namespace_name_preserves_existing_names() {
        let blue = router_namespace_name("blue");
        let green = router_namespace_name("green");

        assert_eq!(blue, "vnet-r-73a92000e74f4dc8");
        assert_eq!(green, "vnet-r-81963e2dcd4e12c5");
        assert_eq!(blue, router_namespace_name("blue"));
        assert_ne!(blue, green);
    }
}
