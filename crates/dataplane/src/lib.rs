//! Linux kernel networking backend for local v0.1 networks.
//!
//! Every network gets a private router namespace. Every endpoint gets a separate
//! namespace and a point-to-point veth into that router. Workload packets always
//! pass through the router firewall, including packets between endpoints in the
//! same subnet; the host's global forwarding settings are never changed.

#[cfg(target_os = "linux")]
use std::process::Command;
use thiserror::Error;
use vnet_core::{Endpoint, EndpointAttachment, NetworkConfig};

mod utility_command;
pub use utility_command::network_command;
#[cfg(target_os = "linux")]
pub use utility_command::restrict_helper_utilities;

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
    #[error(
        "decision capture requires {required} baseline observers, exceeding the router limit of {limit}"
    )]
    CaptureObserverLimit { required: usize, limit: usize },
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
    #[error("network `{0}` is owned by a remote vNET agent")]
    RemoteOwned(String),
    #[error("remote lease has insufficient time remaining")]
    LeaseExpired,
    #[error("invalid nftables policy counter output: {0}")]
    CounterOutput(String),
    #[error("remote authority operation failed: {0}")]
    Authority(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCounter {
    pub policy: String,
    pub packets: u64,
    pub bytes: u64,
}

/// Enables privacy-limited first-flow NFLOG decisions for one router namespace.
/// The caller supplies the applied desired-state revision as the generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecisionCaptureConfig {
    pub group: u16,
    pub generation: u64,
}

impl DecisionCaptureConfig {
    fn validate(self) -> Result<Self, DataplaneError> {
        if !(1..=32).contains(&self.group) || self.generation == 0 {
            return Err(DataplaneError::Authority(
                "invalid policy decision capture group or generation".into(),
            ));
        }
        Ok(self)
    }
}

/// Interface and router address Docker needs when it joins an endpoint sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerJoinInfo {
    pub source_interface: String,
    pub gateway: std::net::IpAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmTapInfo {
    pub tap_name: String,
    pub address: std::net::IpAddr,
    pub prefix_length: u8,
    pub gateway: std::net::IpAddr,
    pub dns_address: Option<std::net::IpAddr>,
    pub dns_domain: Option<String>,
}

#[cfg(target_os = "linux")]
mod authority;
#[cfg(target_os = "linux")]
pub use authority::verify_system_sleep_fenced;
#[cfg(target_os = "linux")]
pub use authority::{LeaseGateState, RemoteNetworkWriter};

/// Serializes one network's desired-state snapshot, dataplane mutation and acknowledgment.
pub struct NetworkWriter<'a> {
    network: &'a str,
    #[cfg(target_os = "linux")]
    _lock: std::fs::File,
}

impl<'a> NetworkWriter<'a> {
    pub fn acquire(network: &'a str) -> Result<Self, DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            let lock = linux::network_writer_lock(network)?;
            authority::ensure_local_allowed(network)?;
            Ok(Self {
                network,
                _lock: lock,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = network;
            Err(DataplaneError::Unsupported)
        }
    }

    fn check_scope(&self, network: &str) -> Result<(), DataplaneError> {
        if self.network != network {
            return Err(DataplaneError::InvalidEndpoint(network.to_owned()));
        }
        Ok(())
    }

    /// Ensure this writer's local router namespace exists before a listener is
    /// attached to it. The emergency guard keeps forwarding closed until the
    /// next complete policy transaction.
    pub fn ensure_decision_capture_namespace(&self) -> Result<(), DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            let router = linux::router_namespace_name(self.network);
            if !authority::namespace_present(&router)? {
                linux::ensure_namespace(&router)?;
                authority::ensure_guard_closed(&router)
                    .inspect_err(|_| authority::fail_closed(&router))?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    /// Return the namespace mount identity so the agent can detect deletion
    /// and recreation while a collector thread still pins the old namespace.
    pub fn decision_capture_namespace_identity(&self) -> Result<(u64, u64), DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            self.ensure_decision_capture_namespace()?;
            let path =
                std::path::Path::new("/run/netns").join(linux::router_namespace_name(self.network));
            let metadata = std::fs::metadata(path)?;
            Ok((metadata.dev(), metadata.ino()))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    /// Return a capture namespace identity only when the namespace already
    /// exists. Unlike `decision_capture_namespace_identity`, this does not
    /// create an absent namespace or install the remote lease guard.
    pub fn existing_decision_capture_namespace_identity(
        &self,
    ) -> Result<Option<(u64, u64)>, DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let path =
                std::path::Path::new("/run/netns").join(linux::router_namespace_name(self.network));
            match std::fs::metadata(path) {
                Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    /// Install only observers for the already applied policy, or remove them.
    /// The writer lock covers both the handle snapshot and the atomic edit.
    /// `expected` binds the listener's fingerprint and namespace (device, inode).
    pub fn update_decision_capture(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<DecisionCaptureConfig>,
        expected: (&str, (u64, u64)),
    ) -> Result<(), DataplaneError> {
        let script = self.decision_capture_changes(
            config,
            endpoints,
            policy_endpoints,
            peers,
            capture,
            expected,
        );
        #[cfg(target_os = "linux")]
        {
            match script {
                Ok(script) => linux::capture::apply(self.network, &script),
                Err(error @ DataplaneError::CaptureObserverLimit { .. }) => {
                    // Under the writer lock, clear only recognized observers
                    // from the same enforced policy and namespace.
                    let cleanup = self.decision_capture_changes(
                        config,
                        endpoints,
                        policy_endpoints,
                        peers,
                        None,
                        expected,
                    )?;
                    linux::capture::apply(self.network, &cleanup)?;
                    Err(error)
                }
                Err(error) => Err(error),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = script?;
            Err(DataplaneError::Unsupported)
        }
    }

    /// Require every expected observer at its verdict, including ingress and
    /// the implicit forward-chain default deny.
    pub fn decision_capture_matches(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: DecisionCaptureConfig,
        expected: (&str, (u64, u64)),
    ) -> Result<bool, DataplaneError> {
        Ok(self
            .decision_capture_changes(
                config,
                endpoints,
                policy_endpoints,
                peers,
                Some(capture),
                expected,
            )?
            .is_empty())
    }

    fn decision_capture_changes(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<DecisionCaptureConfig>,
        expected: (&str, (u64, u64)),
    ) -> Result<String, DataplaneError> {
        self.check_scope(&config.network.name)?;
        for endpoint in endpoints.iter().chain(policy_endpoints) {
            self.check_scope(&endpoint.network)?;
        }
        let capture = capture.map(DecisionCaptureConfig::validate).transpose()?;
        let (fingerprint, identity) = expected;
        if self.existing_decision_capture_namespace_identity()? != Some(identity) {
            return Err(DataplaneError::Authority(
                "decision capture namespace changed".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            linux::capture::changes(
                config,
                endpoints,
                policy_endpoints,
                peers,
                capture,
                fingerprint,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (peers, capture, fingerprint);
            Err(DataplaneError::Unsupported)
        }
    }

    /// Best-effort callers can clean up even after desired state is withdrawn.
    /// This never creates a router or modifies the authority gate.
    pub fn clear_decision_capture(&self) -> Result<(), DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            linux::capture::clear(self.network)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn reconcile(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<(), DataplaneError> {
        self.reconcile_with_removals(config, endpoints, &[])
    }

    /// Read live policy counters while holding the same lock as reconciles.
    pub fn policy_counters(&self) -> Result<Vec<PolicyCounter>, DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            linux::policy_counters(self.network)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    /// Quarantine forwarding before removing obsolete interfaces, then activate
    /// policy and DNS for the remaining endpoints.
    pub fn reconcile_with_removals(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        removed: &[Endpoint],
    ) -> Result<(), DataplaneError> {
        self.reconcile_with_peering(config, endpoints, removed, &[])
    }

    /// Reconcile local endpoint policy together with independently approved direct peers.
    pub fn reconcile_with_peering(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        removed: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
    ) -> Result<(), DataplaneError> {
        self.reconcile_with_policy_endpoints(config, endpoints, endpoints, removed, peers)
    }

    /// Reconcile local workload links while evaluating policies against a
    /// possibly broader inventory of endpoints in the same network.
    pub fn reconcile_with_policy_endpoints(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        removed: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
    ) -> Result<(), DataplaneError> {
        self.check_scope(&config.network.name)?;
        for endpoint in removed {
            self.check_scope(&endpoint.network)?;
        }
        for endpoint in policy_endpoints {
            self.check_scope(&endpoint.network)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::reconcile_held(config, endpoints, policy_endpoints, removed, peers)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            let _ = policy_endpoints;
            let _ = peers;
            Err(DataplaneError::Unsupported)
        }
    }

    /// Reconcile with optional decision capture. Enabling capture is part of
    /// the same firewall transaction as the associated policy generation.
    pub fn reconcile_with_decision_capture(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        removed: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<DecisionCaptureConfig>,
    ) -> Result<(), DataplaneError> {
        self.check_scope(&config.network.name)?;
        for endpoint in removed.iter().chain(policy_endpoints) {
            self.check_scope(&endpoint.network)?;
        }
        let capture = capture.map(DecisionCaptureConfig::validate).transpose()?;
        #[cfg(target_os = "linux")]
        {
            linux::reconcile_held_with_capture(
                config,
                endpoints,
                policy_endpoints,
                removed,
                peers,
                capture,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (endpoints, policy_endpoints, removed, peers, capture);
            Err(DataplaneError::Unsupported)
        }
    }

    /// Consume the writer and release it after the child attests namespace
    /// entry. The workload itself runs without holding a network lock.
    pub fn run(self, endpoint: &Endpoint, command: &[String]) -> Result<i32, DataplaneError> {
        self.check_scope(&endpoint.network)?;
        #[cfg(target_os = "linux")]
        {
            linux::run_held(self, endpoint, command)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = command;
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn dns_ready(&self, config: &NetworkConfig) -> Result<bool, DataplaneError> {
        self.check_scope(&config.network.name)?;
        #[cfg(target_os = "linux")]
        {
            linux::dns_ready(config)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn dns_state_ready(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        self.check_scope(&config.network.name)?;
        for endpoint in endpoints {
            self.check_scope(&endpoint.network)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::dns_state_ready(config, endpoints)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn gateway_ready(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        self.check_scope(&config.network.name)?;
        for endpoint in endpoints {
            self.check_scope(&endpoint.network)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::gateway_ready(config, endpoints)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn endpoints_ready(&self, endpoints: &[Endpoint]) -> Result<bool, DataplaneError> {
        self.check_scope(self.network)?;
        for endpoint in endpoints {
            self.check_scope(&endpoint.network)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::endpoints_ready(self.network, endpoints)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn endpoint_addresses_ready(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        self.check_scope(&config.network.name)?;
        for endpoint in endpoints {
            self.check_scope(&endpoint.network)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::endpoint_addresses_ready(config, endpoints)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn endpoint_routes_ready(&self, endpoints: &[Endpoint]) -> Result<bool, DataplaneError> {
        self.check_scope(self.network)?;
        for endpoint in endpoints {
            self.check_scope(&endpoint.network)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::endpoint_routes_ready(self.network, endpoints)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            Err(DataplaneError::Unsupported)
        }
    }

    /// Derive the persisted endpoint's target name even if its TAP is absent.
    pub fn vm_tap_name(&self, endpoint: &Endpoint) -> Result<String, DataplaneError> {
        self.check_scope(&endpoint.network)?;
        #[cfg(target_os = "linux")]
        {
            linux::vm_tap::name(endpoint)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn vm_tap_info(
        &self,
        config: &NetworkConfig,
        endpoint: &Endpoint,
    ) -> Result<VmTapInfo, DataplaneError> {
        self.check_scope(&config.network.name)?;
        self.check_scope(&endpoint.network)?;
        #[cfg(target_os = "linux")]
        {
            linux::vm_tap::info(config, endpoint)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    /// Return the internally derived interface and gateway for a Docker endpoint.
    pub fn docker_join_info(&self, endpoint: &Endpoint) -> Result<DockerJoinInfo, DataplaneError> {
        self.check_scope(&endpoint.network)?;
        if endpoint.attachment != EndpointAttachment::Docker {
            return Err(DataplaneError::InvalidEndpoint(
                "Docker join requested for a namespace endpoint".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let (gateway, _, _) = linux::transit_pair(endpoint)?;
            linux::docker_join_info(endpoint, gateway)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    /// Reconcile desired state and prepare a Docker endpoint's host-side veth.
    pub fn attach_docker_endpoint(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        endpoint: &Endpoint,
    ) -> Result<DockerJoinInfo, DataplaneError> {
        self.check_scope(&config.network.name)?;
        self.check_scope(&endpoint.network)?;
        if endpoint.attachment != EndpointAttachment::Docker
            || !endpoints.iter().any(|candidate| candidate == endpoint)
        {
            return Err(DataplaneError::InvalidEndpoint(
                "Docker endpoint must be present in the desired snapshot".into(),
            ));
        }
        for candidate in endpoints {
            self.check_scope(&candidate.network)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::reconcile_held(config, endpoints, endpoints, &[], &[])?;
            let subnet = config
                .subnets
                .iter()
                .find(|subnet| subnet.name == endpoint.subnet)
                .ok_or_else(|| {
                    DataplaneError::InvalidEndpoint("Docker endpoint subnet is missing".into())
                })?;
            let gateway = linux::subnet_gateway_address(subnet.cidr)?;
            linux::docker_join_info(endpoint, gateway)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn endpoint_network_routes_ready(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        self.check_scope(&config.network.name)?;
        for endpoint in endpoints {
            self.check_scope(&endpoint.network)?;
        }
        #[cfg(target_os = "linux")]
        {
            linux::endpoint_network_routes_ready(config, endpoints)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn enforcement_fingerprint(
        &self,
        config: &NetworkConfig,
    ) -> Result<String, DataplaneError> {
        self.check_scope(&config.network.name)?;
        #[cfg(target_os = "linux")]
        {
            linux::enforcement_fingerprint(config)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn remove_endpoint(&self, endpoint: &Endpoint) -> Result<(), DataplaneError> {
        self.check_scope(&endpoint.network)?;
        #[cfg(target_os = "linux")]
        {
            linux::remove_endpoint_locked(endpoint)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(DataplaneError::Unsupported)
        }
    }

    pub fn remove_network(&self, endpoints: &[Endpoint]) -> Result<(), DataplaneError> {
        #[cfg(target_os = "linux")]
        {
            linux::remove_network_locked(self.network, endpoints)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoints;
            Err(DataplaneError::Unsupported)
        }
    }
}

#[cfg(target_os = "linux")]
#[path = "."]
mod linux {
    pub(super) mod capture;
    mod dns_control;
    mod dns_owner;
    mod gateway;
    pub(super) mod vm_tap;
    use super::*;
    use ipnet::IpNet;
    use std::{
        collections::HashSet,
        env, fs,
        io::{self, Write},
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        os::fd::AsRawFd,
        process::{Output, Stdio},
        str::FromStr,
    };
    use vnet_core::dataplane_hash as hash;
    use vnet_core::{PolicyAction, Protocol, address_in_subnet};
    use vnet_dns::{
        DnsEndpointSnapshot, DnsForwardingSnapshot, REGISTRY_SNAPSHOT_VERSION, RegistrySnapshot,
    };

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

    fn peer_pidfd_diagnostic(result: std::io::Result<()>) -> (bool, String) {
        match result {
            Ok(()) => (
                true,
                "available for cross-process DNS peer verification".into(),
            ),
            Err(error) => (
                false,
                format!(
                    "the local privileged helper and cross-process DNS require SO_PEERPIDFD (upstream Linux 6.5 or a compatible backport); install it or use only the direct root CLI path: {error}"
                ),
            ),
        }
    }

    pub fn doctor() -> Vec<Diagnostic> {
        let mut checks = Vec::new();
        for command in ["ip", "sysctl", "nft", "setpriv", "conntrack"] {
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

        let (peer_pidfd_available, peer_pidfd_detail) =
            peer_pidfd_diagnostic(dns_control::probe_peer_pidfd());
        checks.push(Diagnostic {
            component: "SO_PEERPIDFD",
            available: peer_pidfd_available,
            detail: peer_pidfd_detail,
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

    /// Returns the stable name of the Linux router namespace for a network.
    pub fn router_namespace_name(network: &str) -> String {
        format!("vnet-r-{:016x}", hash(&[network]))
    }

    /// All local writers use the same persistent inode, including namespace creation and removal.
    pub fn network_writer_lock(network: &str) -> io::Result<fs::File> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
        let dir = std::path::Path::new("/run/vnet-writers");
        match fs::DirBuilder::new().mode(0o755).create(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let st = fs::symlink_metadata(dir)?;
        if !st.is_dir() || st.uid() != 0 || st.mode() & 0o022 != 0 {
            return Err(io::Error::other("untrusted vNET writer lock directory"));
        }
        let lock_path = dir.join(router_namespace_name(network));
        let file = match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&lock_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let existing = fs::symlink_metadata(&lock_path)?;
                if !trusted_network_writer_lock(&existing) {
                    return Err(io::Error::other("untrusted vNET writer lock file"));
                }
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                    .open(&lock_path)?
            }
            Err(error) => return Err(error),
        };
        let lock_metadata = file.metadata()?;
        if !trusted_network_writer_lock(&lock_metadata) {
            return Err(io::Error::other("untrusted vNET writer lock file"));
        }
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

    fn trusted_network_writer_lock(metadata: &fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;

        metadata.is_file()
            && metadata.uid() == 0
            && metadata.mode() & 0o7777 == 0o600
            && metadata.nlink() == 1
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

    fn dns_registry(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        dns: &vnet_core::DnsSpec,
    ) -> Result<dns_owner::Replacement, DataplaneError> {
        let domain = dns.domain.trim_end_matches('.');
        dns_owner::Replacement::new(RegistrySnapshot {
            version: REGISTRY_SNAPSHOT_VERSION,
            network: config.network.name.clone(),
            zone: format!("{domain}."),
            forwarding: dns
                .forwarding
                .iter()
                .map(|rule| DnsForwardingSnapshot {
                    zone: rule.zone.clone(),
                    upstreams: rule.upstreams.clone(),
                    validate_dnssec: rule.validate_dnssec,
                })
                .collect(),
            endpoints: endpoints
                .iter()
                .map(|endpoint| DnsEndpointSnapshot {
                    endpoint_id: endpoint.id.clone(),
                    name: format!("{}.{domain}.", endpoint.name),
                    addresses: vec![endpoint.address],
                })
                .collect(),
        })
    }

    fn dns_bind(config: &NetworkConfig) -> SocketAddr {
        match config.network.cidr.addr() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 53),
        }
    }

    fn docker_dns_address(config: &NetworkConfig) -> IpAddr {
        match config.network.cidr {
            IpNet::V4(_) => IpAddr::V4(vnet_core::DOCKER_DNS_IPV4),
            IpNet::V6(_) => IpAddr::V6(vnet_core::DOCKER_DNS_IPV6),
        }
    }

    fn docker_dns_address_present(
        config: &NetworkConfig,
        router: &str,
    ) -> Result<bool, DataplaneError> {
        let address = docker_dns_address(config);
        let family = if address.is_ipv4() { "-4" } else { "-6" };
        let output = checked(
            "ip",
            &["-j", family, "-n", router, "addr", "show", "dev", "lo"],
        )?;
        let links: Vec<serde_json::Value> =
            serde_json::from_slice(&output.stdout).map_err(|e| {
                DataplaneError::InvalidEndpoint(format!(
                    "invalid router DNS address inventory: {e}"
                ))
            })?;
        Ok(links
            .iter()
            .filter_map(|link| link.get("addr_info").and_then(serde_json::Value::as_array))
            .flatten()
            .any(|item| {
                item.get("local").and_then(serde_json::Value::as_str)
                    == Some(address.to_string().as_str())
            }))
    }

    fn reconcile_docker_dns_address(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        router: &str,
    ) -> Result<(), DataplaneError> {
        let wanted = config.dns.as_ref().is_some_and(|dns| dns.enabled)
            && endpoints
                .iter()
                .any(|endpoint| !namespace_endpoint(endpoint));
        let address = docker_dns_address(config);
        let cidr = format!("{}/{}", address, if address.is_ipv4() { 32 } else { 128 });
        if wanted {
            checked("ip", &["-n", router, "addr", "replace", &cidr, "dev", "lo"])?;
        } else if docker_dns_address_present(config, router)? {
            checked("ip", &["-n", router, "addr", "del", &cidr, "dev", "lo"])?;
        }
        Ok(())
    }

    fn docker_dns_address_ready(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        router: &str,
    ) -> Result<bool, DataplaneError> {
        let wanted = config.dns.as_ref().is_some_and(|dns| dns.enabled)
            && endpoints
                .iter()
                .any(|endpoint| !namespace_endpoint(endpoint));
        Ok(docker_dns_address_present(config, router)? == wanted)
    }

    pub(super) use dns_owner::owns as owns_dns;

    pub(super) fn dns_ready(config: &NetworkConfig) -> Result<bool, DataplaneError> {
        dns_owner::ready(&config.network.name, dns_bind(config))
    }

    fn resolver_file_matches(path: &std::path::Path, expected: &str) -> bool {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        let mut options = fs::OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let Ok(file) = options.open(path) else {
            return false;
        };
        let Ok(metadata) = file.metadata() else {
            return false;
        };
        if !metadata.is_file() || metadata.len() != expected.len() as u64 {
            return false;
        }
        let mut actual = String::new();
        file.take(expected.len() as u64 + 1)
            .read_to_string(&mut actual)
            .is_ok()
            && actual == expected
    }

    fn resolver_file_absent(endpoint: &Endpoint) -> bool {
        matches!(
            fs::symlink_metadata(resolver_path(endpoint)),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        )
    }

    fn namespace_endpoint(endpoint: &Endpoint) -> bool {
        endpoint.attachment == EndpointAttachment::Namespace
    }

    pub(super) fn dns_state_ready(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        let router = router_namespace_name(&config.network.name);
        if !namespace_names()?.contains(&router) {
            return Ok(false);
        }
        for endpoint in endpoints {
            if endpoint.network != config.network.name {
                return Err(DataplaneError::InvalidEndpoint(endpoint.name.clone()));
            }
        }
        let enabled = config.dns.as_ref().is_some_and(|dns| dns.enabled);
        if !enabled {
            return Ok(docker_dns_address_ready(config, endpoints, &router)?
                && !owns_dns(&config.network.name)
                && endpoints
                    .iter()
                    .filter(|endpoint| namespace_endpoint(endpoint))
                    .all(resolver_file_absent));
        }
        if !dns_ready(config)? {
            return Ok(false);
        }
        if !docker_dns_address_ready(config, endpoints, &router)? {
            return Ok(false);
        }
        for endpoint in endpoints {
            if !namespace_endpoint(endpoint) {
                continue;
            }
            let (resolver, _, _) = transit_pair(endpoint)?;
            let expected = format!("nameserver {resolver}\noptions attempts:1 timeout:1\n");
            if !resolver_file_matches(&resolver_path(endpoint), &expected) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn reconcile_dns(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        router: &str,
        registry: Option<dns_owner::Replacement>,
    ) -> Result<(), DataplaneError> {
        let network = &config.network.name;
        let Some(registry) = registry else {
            dns_owner::stop(network)?;
            for endpoint in endpoints
                .iter()
                .filter(|endpoint| namespace_endpoint(endpoint))
            {
                remove_resolver(endpoint)?;
            }
            return Ok(());
        };
        let bind = dns_bind(config);
        dns_owner::replace(network, router, bind, registry)?;
        for endpoint in endpoints
            .iter()
            .filter(|endpoint| namespace_endpoint(endpoint))
        {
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

    fn docker_link_alias(endpoint: &Endpoint) -> String {
        format!(
            "vnet-docker-{:016x}",
            hash(&[&endpoint.network, &endpoint.id])
        )
    }

    fn docker_link_info(
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Option<serde_json::Value>, DataplaneError> {
        if !link_exists(namespace, name) {
            return Ok(None);
        }
        let output = match namespace {
            Some(namespace) => checked(
                "ip",
                &["-j", "-d", "-n", namespace, "link", "show", "dev", name],
            )?,
            None => checked("ip", &["-j", "-d", "link", "show", "dev", name])?,
        };
        let links: Vec<serde_json::Value> =
            serde_json::from_slice(&output.stdout).map_err(|error| {
                DataplaneError::InvalidEndpoint(format!("invalid Docker veth inventory: {error}"))
            })?;
        Ok(links.into_iter().next())
    }

    fn docker_link_owned(link: &serde_json::Value, endpoint: &Endpoint) -> bool {
        link.get("ifalias").and_then(serde_json::Value::as_str)
            == Some(docker_link_alias(endpoint).as_str())
            && link
                .get("linkinfo")
                .and_then(|info| info.get("info_kind"))
                .and_then(serde_json::Value::as_str)
                == Some("veth")
    }

    fn docker_link_addresses_match(
        endpoint: &Endpoint,
        addresses: &[u8],
        include_workload: bool,
    ) -> Result<bool, DataplaneError> {
        let links: Vec<serde_json::Value> = serde_json::from_slice(addresses).map_err(|error| {
            DataplaneError::InvalidEndpoint(format!(
                "invalid Docker veth address inventory: {error}"
            ))
        })?;
        let Some(link) = links.first() else {
            return Ok(false);
        };
        let Some(items) = link.get("addr_info").and_then(serde_json::Value::as_array) else {
            return Ok(false);
        };
        let (_, peer, prefix) = transit_pair(endpoint)?;
        let has = |address: IpAddr, prefix: u8| {
            items.iter().any(|item| {
                item.get("local").and_then(serde_json::Value::as_str)
                    == Some(address.to_string().as_str())
                    && item.get("prefixlen").and_then(serde_json::Value::as_u64)
                        == Some(u64::from(prefix))
            })
        };
        let transit = has(peer, prefix);
        let host_prefix = if endpoint.address.is_ipv4() { 32 } else { 128 };
        let workload = has(endpoint.address, host_prefix);
        Ok(transit
            && if include_workload {
                workload
            } else {
                !workload
            })
    }

    fn docker_router_ready(endpoint: &Endpoint) -> Result<bool, DataplaneError> {
        let router = router_namespace_name(&endpoint.network);
        let rif = router_if(endpoint);
        let Some(link) = docker_link_info(Some(&router), &rif)? else {
            return Ok(false);
        };
        if !docker_link_owned(&link, endpoint) {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "router interface {rif} is not owned by Docker endpoint {}",
                endpoint.id
            )));
        }
        let router_index = link.get("ifindex").and_then(serde_json::Value::as_u64);
        let peer_index = link.get("link_index").and_then(serde_json::Value::as_u64);
        let up = link
            .get("flags")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|flags| flags.iter().any(|flag| flag.as_str() == Some("UP")));
        if !up || peer_index.is_none() || peer_index == router_index {
            return Ok(false);
        }
        let addresses = checked("ip", &["-j", "-n", &router, "addr", "show", "dev", &rif])?;
        let (router_address, _, prefix) = transit_pair(endpoint)?;
        let links: Vec<serde_json::Value> =
            serde_json::from_slice(&addresses.stdout).map_err(|error| {
                DataplaneError::InvalidEndpoint(format!(
                    "invalid Docker router address inventory: {error}"
                ))
            })?;
        let has_router_address = links
            .first()
            .and_then(|item| item.get("addr_info"))
            .and_then(serde_json::Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.get("local").and_then(serde_json::Value::as_str)
                        == Some(router_address.to_string().as_str())
                        && item.get("prefixlen").and_then(serde_json::Value::as_u64)
                            == Some(u64::from(prefix))
                })
            });
        if !has_router_address {
            return Ok(false);
        }
        if let Some(host_peer) = docker_link_info(None, &peer_if(endpoint))? {
            if !docker_link_owned(&host_peer, endpoint)
                || host_peer
                    .get("link_index")
                    .and_then(serde_json::Value::as_u64)
                    != router_index
                || host_peer.get("ifindex").and_then(serde_json::Value::as_u64) != peer_index
            {
                return Ok(false);
            }
            let up = host_peer
                .get("flags")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|flags| flags.iter().any(|flag| flag.as_str() == Some("UP")));
            let addresses = checked("ip", &["-j", "addr", "show", "dev", &peer_if(endpoint)])?;
            if !up || !docker_link_addresses_match(endpoint, &addresses.stdout, false)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn ensure_docker_link(
        endpoint: &Endpoint,
        dns_source: Option<IpAddr>,
    ) -> Result<(), DataplaneError> {
        let router = router_namespace_name(&endpoint.network);
        let host = host_if(endpoint);
        let peer = peer_if(endpoint);
        let rif = router_if(endpoint);
        let alias = docker_link_alias(endpoint);
        if let Some(existing) = docker_link_info(Some(&router), &rif)? {
            if !docker_link_owned(&existing, endpoint) {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "router interface {rif} has unexpected ownership"
                )));
            }
            if let Some(host_peer) = docker_link_info(None, &peer)?
                && !docker_link_owned(&host_peer, endpoint)
            {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "host interface {peer} has unexpected ownership"
                )));
            }
        } else {
            // A fully created veth remains in the router when Docker moves its
            // peer into the sandbox. A host peer without its router half is a
            // pre-move crash residue; only remove it when its alias proves
            // ownership.
            for (name, label) in [(&host, "temporary host interface"), (&peer, "Docker peer")] {
                if let Some(existing) = docker_link_info(None, name)? {
                    if !docker_link_owned(&existing, endpoint) {
                        return Err(DataplaneError::InvalidEndpoint(format!(
                            "{label} {name} has unexpected ownership"
                        )));
                    }
                    remove_link(None, name)?;
                }
            }
            checked(
                "ip",
                &["link", "add", &host, "type", "veth", "peer", "name", &peer],
            )?;
            let configure_host = (|| {
                checked("ip", &["link", "set", "dev", &host, "alias", &alias])?;
                checked("ip", &["link", "set", "dev", &peer, "alias", &alias])?;
                checked("ip", &["link", "set", &host, "netns", &router])?;
                checked("ip", &["-n", &router, "link", "set", &host, "name", &rif])?;
                Ok::<(), DataplaneError>(())
            })();
            if let Err(error) = configure_host {
                let _ = remove_docker_endpoint_links(endpoint);
                return Err(error);
            }
        }

        let (router_address, peer_address, prefix) = transit_pair(endpoint)?;
        let endpoint_prefix = if endpoint.address.is_ipv4() { 32 } else { 128 };
        checked("ip", &["-n", &router, "link", "set", &rif, "up"])?;
        checked(
            "ip",
            &[
                "-n",
                &router,
                "addr",
                "replace",
                &address_cidr(router_address, prefix),
                "dev",
                &rif,
            ],
        )?;
        let mut route = vec![
            "-n".to_owned(),
            router.clone(),
            "route".into(),
            "replace".into(),
            address_cidr(endpoint.address, endpoint_prefix),
            "dev".into(),
            rif.clone(),
        ];
        if let Some(source) =
            dns_source.filter(|source| source.is_ipv4() == endpoint.address.is_ipv4())
        {
            route.extend(["src".into(), source.to_string()]);
        }
        checked("ip", &route.iter().map(String::as_str).collect::<Vec<_>>())?;
        if link_exists(None, &peer) {
            checked("ip", &["link", "set", &peer, "up"])?;
            let peer_cidr = address_cidr(peer_address, prefix);
            let mut args = vec!["addr", "replace", &peer_cidr, "dev", &peer];
            if peer_address.is_ipv6() {
                args.push("nodad");
            }
            checked("ip", &args)?;
        }
        Ok(())
    }

    pub(super) fn docker_join_info(
        endpoint: &Endpoint,
        gateway: IpAddr,
    ) -> Result<DockerJoinInfo, DataplaneError> {
        if !docker_router_ready(endpoint)? {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "Docker endpoint {} is not ready to join a sandbox",
                endpoint.id
            )));
        }
        // Join must return a source interface that exists in the host
        // namespace. After Docker moves it into a sandbox, a repeated Join
        // cannot safely return the stale name; Docker must tear down that
        // sandbox and retry endpoint attachment.
        let peer = peer_if(endpoint);
        let Some(host_peer) = docker_link_info(None, &peer)? else {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "Docker endpoint {} peer has moved into a sandbox; tear down the sandbox before retrying Join",
                endpoint.id
            )));
        };
        if !docker_link_owned(&host_peer, endpoint) {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "Docker endpoint {} host peer is not owned by this endpoint",
                endpoint.id
            )));
        }
        Ok(DockerJoinInfo {
            source_interface: peer,
            gateway,
        })
    }

    pub(super) fn subnet_gateway_address(cidr: IpNet) -> Result<IpAddr, DataplaneError> {
        match cidr {
            IpNet::V4(subnet) => {
                let value = u32::from(subnet.network()) + 1;
                let address = IpAddr::V4(value.into());
                if vnet_core::address_in_subnet(address, IpNet::V4(subnet)).is_err()
                    || address == IpAddr::V4(subnet.broadcast())
                {
                    return Err(DataplaneError::InvalidEndpoint(
                        "subnet has no gateway address".into(),
                    ));
                }
                Ok(address)
            }
            IpNet::V6(subnet) => {
                let address = IpAddr::V6((u128::from(subnet.network()) + 1).into());
                if vnet_core::address_in_subnet(address, IpNet::V6(subnet)).is_err() {
                    return Err(DataplaneError::InvalidEndpoint(
                        "subnet has no gateway address".into(),
                    ));
                }
                Ok(address)
            }
        }
    }

    fn reconcile_docker_subnet_gateways(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        router: &str,
    ) -> Result<(), DataplaneError> {
        let subnets: HashSet<_> = endpoints
            .iter()
            .filter(|endpoint| !namespace_endpoint(endpoint))
            .map(|endpoint| endpoint.subnet.as_str())
            .collect();
        for name in subnets {
            let subnet = config
                .subnets
                .iter()
                .find(|subnet| subnet.name == name)
                .ok_or_else(|| {
                    DataplaneError::InvalidEndpoint("Docker endpoint subnet is missing".into())
                })?;
            let address = subnet_gateway_address(subnet.cidr)?;
            replace_address(
                router,
                address,
                if address.is_ipv4() { 32 } else { 128 },
                "lo",
            )?;
        }
        Ok(())
    }

    fn remove_docker_endpoint_links(endpoint: &Endpoint) -> Result<(), DataplaneError> {
        let router = router_namespace_name(&endpoint.network);
        let rif = router_if(endpoint);
        let alias = docker_link_alias(endpoint);
        if let Some(link) = docker_link_info(Some(&router), &rif)? {
            if !docker_link_owned(&link, endpoint) {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "refusing to remove unowned router interface {rif}"
                )));
            }
            checked("ip", &["-n", &router, "link", "del", "dev", &rif])?;
        }
        for name in [peer_if(endpoint), host_if(endpoint)] {
            if let Some(link) = docker_link_info(None, &name)? {
                if !docker_link_owned(&link, endpoint)
                    || link.get("ifalias").and_then(serde_json::Value::as_str)
                        != Some(alias.as_str())
                {
                    return Err(DataplaneError::InvalidEndpoint(format!(
                        "refusing to remove unowned Docker interface {name}"
                    )));
                }
                remove_link(None, &name)?;
            }
        }
        Ok(())
    }

    pub(super) fn policy_counters(network: &str) -> Result<Vec<PolicyCounter>, DataplaneError> {
        let router = router_namespace_name(network);
        let output = checked(
            "ip",
            &[
                "netns", "exec", &router, "nft", "-j", "list", "chain", "inet", "vnet", "forward",
            ],
        )?;
        parse_policy_counters(&output.stdout)
    }

    pub(super) fn enforcement_fingerprint(
        config: &NetworkConfig,
    ) -> Result<String, DataplaneError> {
        enforcement_snapshot(config).map(|(fingerprint, _)| fingerprint)
    }

    fn enforcement_snapshot(
        config: &NetworkConfig,
    ) -> Result<(String, Vec<serde_json::Value>), DataplaneError> {
        let router = router_namespace_name(&config.network.name);
        let forwarding = checked(
            "ip",
            &[
                "netns",
                "exec",
                &router,
                "sysctl",
                "-n",
                "net.ipv4.ip_forward",
                "net.ipv6.conf.all.forwarding",
            ],
        )?;
        let rows = capture::inventory(&router)?;
        let enforcement_policy = capture::enforcement_policy(rows.clone())?;
        let fingerprint = policy_fingerprint(&forwarding.stdout, &enforcement_policy)
            .ok_or_else(|| DataplaneError::Authority("router enforcement is incomplete".into()))?;
        Ok((fingerprint, rows))
    }

    fn policy_fingerprint(forwarding: &[u8], policy: &[u8]) -> Option<String> {
        use sha2::{Digest, Sha256};
        if forwarding != b"1\n1\n" || policy.is_empty() {
            return None;
        }
        Some(format!("{:x}", Sha256::digest(policy)))
    }

    fn parse_policy_counters(output: &[u8]) -> Result<Vec<PolicyCounter>, DataplaneError> {
        use std::collections::BTreeMap;

        let document: serde_json::Value = serde_json::from_slice(output)
            .map_err(|error| DataplaneError::CounterOutput(error.to_string()))?;
        let entries = document
            .get("nftables")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| DataplaneError::CounterOutput("missing nftables array".into()))?;
        let mut totals = BTreeMap::<String, (u64, u64)>::new();
        for entry in entries {
            let Some(rule) = entry.get("rule") else {
                continue;
            };
            if rule.get("table").and_then(serde_json::Value::as_str) != Some("vnet")
                || rule.get("chain").and_then(serde_json::Value::as_str) != Some("forward")
            {
                continue;
            }
            let Some(comment) = rule.get("comment").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(policy_label) = comment.strip_prefix("policy:") else {
                continue;
            };
            let policy = policy_label.split(':').next().unwrap_or(policy_label);
            let counter = rule
                .get("expr")
                .and_then(serde_json::Value::as_array)
                .and_then(|expressions| expressions.iter().find_map(|expr| expr.get("counter")))
                .ok_or_else(|| {
                    DataplaneError::CounterOutput(format!("missing counter for policy `{policy}`"))
                })?;
            let packets = counter
                .get("packets")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    DataplaneError::CounterOutput(format!(
                        "missing packet count for policy `{policy}`"
                    ))
                })?;
            let bytes = counter
                .get("bytes")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    DataplaneError::CounterOutput(format!(
                        "missing byte count for policy `{policy}`"
                    ))
                })?;
            let total = totals.entry(policy.to_owned()).or_default();
            total.0 = total.0.saturating_add(packets);
            total.1 = total.1.saturating_add(bytes);
        }
        Ok(totals
            .into_iter()
            .map(|(policy, (packets, bytes))| PolicyCounter {
                policy,
                packets,
                bytes,
            })
            .collect())
    }

    pub(super) fn checked(program: &str, args: &[&str]) -> Result<Output, DataplaneError> {
        let output = network_command(program).args(args).output().map_err(|e| {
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

    pub(super) fn checked_stdin(
        program: &str,
        args: &[&str],
        input: &str,
    ) -> Result<Output, DataplaneError> {
        checked_stdin_with(program, args, || Ok(input))
    }

    pub(super) fn checked_stdin_with<T: AsRef<str>>(
        program: &str,
        args: &[&str],
        input: impl FnOnce() -> Result<T, DataplaneError>,
    ) -> Result<Output, DataplaneError> {
        checked_stdin_with_after_spawn(program, args, || Ok(()), input)
    }

    pub(super) fn checked_stdin_with_after_spawn<T: AsRef<str>>(
        program: &str,
        args: &[&str],
        after_spawn: impl FnOnce() -> Result<(), DataplaneError>,
        input: impl FnOnce() -> Result<T, DataplaneError>,
    ) -> Result<Output, DataplaneError> {
        let mut child = network_command(program)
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
        // Generate time-sensitive input after spawn. Close stdin and reap
        // the child even when the deadline elapsed or the pipe failed.
        let mut stdin = child.stdin.take().expect("stdin was piped");
        let written = after_spawn().and_then(|()| input()).and_then(|input| {
            stdin
                .write_all(input.as_ref().as_bytes())
                .map_err(|e| DataplaneError::Command {
                    program: program.into(),
                    arguments: args.join(" "),
                    code: None,
                    stderr: e.to_string(),
                })
        });
        drop(stdin);
        let output = child
            .wait_with_output()
            .map_err(|e| DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: None,
                stderr: e.to_string(),
            })?;
        written?;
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

    pub(super) fn ns_exists(name: &str) -> bool {
        network_command("ip")
            .args(["netns", "list"])
            .output()
            .ok()
            .is_some_and(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some(name))
            })
    }

    fn namespace_placeholder_is_unmounted_file(
        path: &std::path::Path,
        owner_uid: u32,
        mountinfo: &str,
    ) -> Result<bool, DataplaneError> {
        use std::os::unix::fs::MetadataExt;

        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if !metadata.file_type().is_file() || metadata.uid() != owner_uid || metadata.len() != 0 {
            return Ok(false);
        }
        // mountinfo encodes whitespace, backslashes, and control bytes as octal
        // escapes, so compare against the encoded mountpoint field.
        let path = path
            .to_string_lossy()
            .replace('\\', "\\134")
            .replace(' ', "\\040")
            .replace('\t', "\\011")
            .replace('\n', "\\012");
        Ok(!mountinfo
            .lines()
            .any(|line| line.split_whitespace().nth(4) == Some(path.as_str())))
    }

    pub(super) fn remove_unmounted_namespace_placeholder(
        name: &str,
    ) -> Result<bool, DataplaneError> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return Ok(false);
        }
        let path = std::path::Path::new("/run/netns").join(name);
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
        if !namespace_placeholder_is_unmounted_file(&path, 0, &mountinfo)? {
            return Ok(false);
        }
        fs::remove_file(path)?;
        Ok(true)
    }

    fn link_exists(namespace: Option<&str>, name: &str) -> bool {
        let output = match namespace {
            Some(ns) => network_command("ip")
                .args(["-n", ns, "link", "show", "dev", name])
                .output(),
            None => network_command("ip")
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

    pub(super) fn ensure_namespace(name: &str) -> Result<(), DataplaneError> {
        let removed_placeholder = remove_unmounted_namespace_placeholder(name)?;
        if removed_placeholder || !ns_exists(name) {
            checked("ip", &["netns", "add", name])?;
        }
        checked("ip", &["-n", name, "link", "set", "lo", "up"])?;
        Ok(())
    }

    pub(super) fn transit_pair(
        endpoint: &Endpoint,
    ) -> Result<(IpAddr, IpAddr, u8), DataplaneError> {
        match endpoint.address {
            IpAddr::V4(_) => {
                // 169.254.0.0/16 is isolated inside each router namespace. Use
                // one stable /31 per endpoint so deleting peers never renumbers.
                let base = u32::from(std::net::Ipv4Addr::new(169, 254, 0, 0));
                let offset = u32::from(vnet_core::ipv4_transit_slot(&endpoint.id)) * 2;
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
                let offset = u128::from(hash(&[&endpoint.id])) * 2;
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
        let alias = native_link_alias(endpoint);
        // Recover veth pairs left under their staging names by an older
        // reconcile that stopped after moving one or both ends. Match both
        // kernel indexes and the veth kind before deleting anything.
        if veth_pair_exists(Some(router), &host, Some(&ens), &peer)?
            || veth_pair_exists(Some(router), &host, None, &peer)?
        {
            remove_link(Some(router), &host)?;
        }
        let router_link = link_exists(Some(router), &rif);
        let endpoint_link = link_exists(Some(&ens), "eth0");
        let host_link = link_exists(None, &host);
        if router_link
            && endpoint_link
            && !veth_pair_exists(Some(router), &rif, Some(&ens), "eth0")?
        {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "router and endpoint interfaces for {} are not a veth pair",
                endpoint.name
            )));
        }
        if router_link != endpoint_link || host_link {
            // A process may stop between veth creation and moving both ends to
            // their namespaces. Only remove links in the managed namespaces
            // when they are veth devices; a deterministic-name collision must
            // leave the unrelated device untouched.
            let router_owned = link_is_veth(Some(router), &rif)?
                && (link_alias_matches(Some(router), &rif, &alias)?
                    || veth_pair_exists(Some(router), &rif, Some(&ens), "eth0")?
                    || veth_pair_exists(Some(router), &rif, Some(&ens), &peer)?
                    || veth_pair_exists(Some(router), &rif, None, &peer)?);
            if router_link && !router_owned {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "router interface {rif} is not owned by endpoint {}",
                    endpoint.name
                )));
            }
            let endpoint_owned = link_is_veth(Some(&ens), "eth0")?
                && (link_alias_matches(Some(&ens), "eth0", &alias)?
                    || veth_pair_exists(Some(&ens), "eth0", Some(router), &rif)?
                    || veth_pair_exists(Some(&ens), "eth0", Some(router), &host)?
                    || veth_pair_exists(Some(&ens), "eth0", None, &host)?);
            if endpoint_link && !endpoint_owned {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "endpoint interface eth0 for {} is not owned by vNET",
                    endpoint.name
                )));
            }
            if host_link && !veth_pair_exists(None, &host, None, &peer)? {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "host interface {host} is not an owned veth pair"
                )));
            }
            remove_link(Some(&ens), "eth0")?;
            remove_link(Some(router), &rif)?;
            remove_link(None, &host)?;
        }
        if !link_exists(Some(router), &rif) && !link_exists(Some(&ens), "eth0") {
            checked(
                "ip",
                &["link", "add", &host, "type", "veth", "peer", "name", &peer],
            )?;
            checked("ip", &["link", "set", "dev", &host, "alias", &alias])?;
            checked("ip", &["link", "set", "dev", &peer, "alias", &alias])?;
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

    const PEERING_ROUTE_PROTOCOL: &str = "243";
    const PEERING_ROUTE_METRIC: &str = "4243";

    fn reconcile_peering_endpoint_routes(
        endpoint: &Endpoint,
        peers: &[vnet_core::PeeringNetworkSpec],
    ) -> Result<(), DataplaneError> {
        let namespace = endpoint_name(endpoint);
        let (router_transit, _, _) = transit_pair(endpoint)?;
        for family in ["-4", "-6"] {
            checked(
                "ip",
                &[
                    "-n",
                    &namespace,
                    family,
                    "route",
                    "flush",
                    "proto",
                    PEERING_ROUTE_PROTOCOL,
                ],
            )?;
        }
        for prefix in peers
            .iter()
            .flat_map(|peer| peer.subnets.iter().map(|s| s.cidr))
        {
            let family = if matches!(prefix, ipnet::IpNet::V4(_)) {
                "-4"
            } else {
                "-6"
            };
            checked(
                "ip",
                &[
                    "-n",
                    &namespace,
                    family,
                    "route",
                    "replace",
                    &prefix.to_string(),
                    "via",
                    &router_transit.to_string(),
                    "dev",
                    "eth0",
                    "src",
                    &endpoint.address.to_string(),
                    "proto",
                    PEERING_ROUTE_PROTOCOL,
                    "metric",
                    PEERING_ROUTE_METRIC,
                ],
            )?;
        }
        Ok(())
    }

    fn nft_quote(value: &str) -> String {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn append_policy_rules(
        rules: &mut Vec<String>,
        config: &NetworkConfig,
        policy_endpoints: &[Endpoint],
        action: &PolicyAction,
        capture: Option<&PolicyDecisionCapture>,
        subnet_observers: &mut std::collections::BTreeMap<String, capture::SubnetObserver>,
    ) -> Result<(), DataplaneError> {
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

            let resolve_endpoint = |endpoint_id: &Option<String>,
                                    subnet: &vnet_core::SubnetSpec,
                                    side: &str|
             -> Result<Option<Option<IpAddr>>, DataplaneError> {
                let Some(endpoint_id) = endpoint_id else {
                    return Ok(Some(None));
                };
                let Some(endpoint) = policy_endpoints
                    .iter()
                    .find(|endpoint| endpoint.id == *endpoint_id)
                else {
                    return Ok(None);
                };
                if endpoint.network != config.network.name || endpoint.subnet != subnet.name {
                    return Err(DataplaneError::InvalidEndpoint(format!(
                        "policy {} {side} endpoint {} does not belong to subnet {} in network {}",
                        policy.name, endpoint_id, subnet.name, config.network.name
                    )));
                }
                Ok(Some(Some(endpoint.address)))
            };
            let Some(source_endpoint) =
                resolve_endpoint(&policy.source_endpoint_id, source, "source")?
            else {
                continue;
            };
            let Some(destination_endpoint) =
                resolve_endpoint(&policy.destination_endpoint_id, destination, "destination")?
            else {
                continue;
            };
            let audit_endpoint_id = one_selected_endpoint(
                policy.source_endpoint_id.as_deref(),
                policy.destination_endpoint_id.as_deref(),
            )
            .filter(|id| {
                policy_endpoints
                    .iter()
                    .filter(|endpoint| endpoint.id == *id)
                    .count()
                    == 1
            });
            let source_v4 = source_endpoint
                .map(|address| address.is_ipv4())
                .unwrap_or(matches!(source.cidr, ipnet::IpNet::V4(_)));
            let destination_v4 = destination_endpoint
                .map(|address| address.is_ipv4())
                .unwrap_or(matches!(destination.cidr, ipnet::IpNet::V4(_)));
            if source_v4 != destination_v4 {
                continue;
            }
            let fam = if source_v4 { "ip" } else { "ip6" };
            let source_match = source_endpoint
                .map(|address| address.to_string())
                .unwrap_or_else(|| source.cidr.to_string());
            let destination_match = destination_endpoint
                .map(|address| address.to_string())
                .unwrap_or_else(|| destination.cidr.to_string());
            let base = format!(
                "{fam} saddr {} {fam} daddr {}",
                source_match, destination_match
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
            if matches!(action, PolicyAction::Allow) {
                selector = format!("ct state new {selector}");
            }
            if let Some(capture) = capture {
                let decision_selector = if matches!(action, PolicyAction::Deny) {
                    format!("ct state new {selector}")
                } else {
                    selector.clone()
                };
                let protocol = match policy.protocol {
                    Protocol::Any => "any",
                    Protocol::Tcp => "tcp",
                    Protocol::Udp => "udp",
                    Protocol::Icmp => "icmp",
                };
                let decision = if matches!(action, PolicyAction::Allow) {
                    "allow"
                } else {
                    "deny"
                };
                let ports = policy
                    .ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let policy_id = stable_policy_id(&format!(
                    "local|{}|{}|{}|{}|{}|{}|{}|{}",
                    config.network.name,
                    policy.source,
                    policy.destination,
                    policy.source_endpoint_id.as_deref().unwrap_or("*"),
                    policy.destination_endpoint_id.as_deref().unwrap_or("*"),
                    protocol,
                    ports,
                    decision
                ));
                let observer = capture.log_rule_with_endpoint(
                    "forward",
                    &decision_selector,
                    &policy_id,
                    decision,
                    audit_endpoint_id,
                );
                if policy.source_endpoint_id.is_none() && policy.destination_endpoint_id.is_none() {
                    subnet_observers.insert(
                        observer.clone(),
                        capture::SubnetObserver {
                            subnet: source.name.clone(),
                            selector: decision_selector,
                            policy_id,
                            decision,
                        },
                    );
                }
                rules.push(observer);
            }
            rules.push(format!(
                "add rule inet vnet forward {selector} counter {} comment {}",
                if matches!(action, PolicyAction::Deny) {
                    "drop"
                } else {
                    "accept"
                },
                nft_quote(&format!("policy:{}", policy.name))
            ));
            if matches!(action, PolicyAction::Deny) {
                // An explicit deny must also revoke server-to-client packets
                // from an already established flow. Those packets use the
                // connection's original tuple and would otherwise match a
                // still-present allow policy's reply rule below.
                let mut reply = format!(
                    "ct state established ct direction reply ct original {fam} saddr {} ct original {fam} daddr {}",
                    source_match, destination_match
                );
                if let Some(proto_ct) = proto_ct {
                    reply.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if let Some(proto_match) = proto_match {
                    reply.push_str(&format!(" {proto_match}"));
                }
                append_policy_ports(&mut reply, "sport", &policy.ports);
                if let Some(capture) = capture {
                    let identity = format!(
                        "local|{}|{}|{}|{}|{}|{}|{}|reply_denied",
                        config.network.name,
                        policy.source,
                        policy.destination,
                        policy.source_endpoint_id.as_deref().unwrap_or("*"),
                        policy.destination_endpoint_id.as_deref().unwrap_or("*"),
                        match policy.protocol {
                            Protocol::Any => "any",
                            Protocol::Tcp => "tcp",
                            Protocol::Udp => "udp",
                            Protocol::Icmp => "icmp",
                        },
                        policy
                            .ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    );
                    // Reply-deny matches every packet in an established flow.
                    // Sample it in-kernel so audit capture cannot flood NFLOG.
                    let sampled_reply = format!("{reply} limit rate 10/second burst 50 packets");
                    rules.push(capture.log_rule_with_endpoint(
                        "forward",
                        &sampled_reply,
                        &stable_policy_id(&identity),
                        "reply_denied",
                        audit_endpoint_id,
                    ));
                }
                rules.push(format!(
                    "add rule inet vnet forward {reply} counter drop comment {}",
                    nft_quote(&format!("policy:{}:reply-deny", policy.name))
                ));
            }
            if matches!(action, PolicyAction::Allow) {
                // Ports are enforced on new flows. Established and related
                // conntrack entries retain that decision. Match ports on the
                // current packet instead of `ct original proto-dst`, which is
                // unsupported by nftables 1.0.6.
                let mut established = format!(
                    "ct state established ct direction original ct original {fam} saddr {} ct original {fam} daddr {}",
                    source_match, destination_match
                );
                if let Some(proto_ct) = proto_ct {
                    established.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if let Some(proto_match) = proto_match {
                    established.push_str(&format!(" {proto_match}"));
                }
                append_policy_ports(&mut established, "dport", &policy.ports);
                rules.push(format!(
                    "add rule inet vnet forward {established} counter accept comment {}",
                    nft_quote(&format!("policy:{}:established", policy.name))
                ));
                let mut response = format!(
                    "ct state established ct direction reply ct original {fam} saddr {} ct original {fam} daddr {}",
                    source_match, destination_match
                );
                if let Some(proto_ct) = proto_ct {
                    response.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if let Some(proto_match) = proto_match {
                    response.push_str(&format!(" {proto_match}"));
                }
                append_policy_ports(&mut response, "sport", &policy.ports);
                rules.push(format!(
                    "add rule inet vnet forward {response} counter accept comment {}",
                    nft_quote(&format!("policy:{}:reply", policy.name))
                ));
                let mut related = format!(
                    "ct state related ct direction reply ct original {fam} saddr {} ct original {fam} daddr {}",
                    source_match, destination_match
                );
                if let Some(proto_ct) = proto_ct {
                    related.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                rules.push(format!(
                    "add rule inet vnet forward {related} counter accept comment {}",
                    nft_quote(&format!("policy:{}:related", policy.name))
                ));
            }
        }
        Ok(())
    }

    fn append_policy_ports(selector: &mut String, direction: &str, ports: &[u16]) {
        if !ports.is_empty() {
            selector.push_str(&format!(
                " {direction} {{ {} }}",
                ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    fn append_peering_policy_rules(
        rules: &mut Vec<String>,
        config: &NetworkConfig,
        policy_endpoints: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        action: &PolicyAction,
        capture: Option<&PolicyDecisionCapture>,
    ) {
        for peer in peers {
            let belongs_to_pair = |policy: &vnet_core::PeeringPolicySpec| {
                (policy.source_network == config.network.name
                    && policy.destination_network == peer.network)
                    || (policy.destination_network == config.network.name
                        && policy.source_network == peer.network)
            };
            let same_selector =
                |left: &vnet_core::PeeringPolicySpec, right: &vnet_core::PeeringPolicySpec| {
                    left.source_network == right.source_network
                        && left.source_subnet == right.source_subnet
                        && left.destination_network == right.destination_network
                        && left.destination_subnet == right.destination_subnet
                        && left.source_endpoint_id == right.source_endpoint_id
                        && left.destination_endpoint_id == right.destination_endpoint_id
                        && left.protocol == right.protocol
                        && left.ports == right.ports
                };
            let local_policies = config
                .peering_policies
                .iter()
                .filter(|policy| belongs_to_pair(policy))
                .collect::<Vec<_>>();
            let remote_policies = peer
                .policies
                .iter()
                .filter(|policy| belongs_to_pair(policy))
                .collect::<Vec<_>>();
            let mut emitted = std::collections::BTreeSet::new();
            for policy in local_policies.iter().chain(remote_policies.iter()) {
                let has_local_allow = local_policies.iter().any(|candidate| {
                    same_selector(candidate, policy)
                        && matches!(candidate.action, PolicyAction::Allow)
                });
                let has_remote_allow = remote_policies.iter().any(|candidate| {
                    same_selector(candidate, policy)
                        && matches!(candidate.action, PolicyAction::Allow)
                });
                let has_deny =
                    local_policies
                        .iter()
                        .chain(remote_policies.iter())
                        .any(|candidate| {
                            same_selector(candidate, policy)
                                && matches!(candidate.action, PolicyAction::Deny)
                        });
                if matches!(action, PolicyAction::Deny) && !has_deny {
                    continue;
                }
                if matches!(action, PolicyAction::Allow)
                    && (!has_local_allow || !has_remote_allow || has_deny)
                {
                    continue;
                }
                let key = format!(
                    "{}:{}:{}:{}:{:?}:{:?}:{:?}:{:?}:{:?}",
                    policy.source_network,
                    policy.source_subnet,
                    policy.destination_network,
                    policy.destination_subnet,
                    policy.source_endpoint_id,
                    policy.destination_endpoint_id,
                    policy.protocol,
                    policy.ports,
                    action
                );
                if !emitted.insert(key) {
                    continue;
                }
                let lookup = |network: &str, subnet: &str| {
                    if network == config.network.name {
                        config.subnets.iter().find(|item| item.name == subnet)
                    } else if network == peer.network {
                        peer.subnets.iter().find(|item| item.name == subnet)
                    } else {
                        None
                    }
                };
                let (Some(source), Some(destination)) = (
                    lookup(&policy.source_network, &policy.source_subnet),
                    lookup(&policy.destination_network, &policy.destination_subnet),
                ) else {
                    continue;
                };
                let endpoint_address =
                    |network: &str, subnet: &str, endpoint_id: Option<&str>, cidr: ipnet::IpNet| {
                        let endpoint_id = endpoint_id?;
                        if network == config.network.name {
                            policy_endpoints
                                .iter()
                                .find(|endpoint| {
                                    endpoint.id == endpoint_id
                                        && endpoint.subnet == subnet
                                        && cidr.contains(&endpoint.address)
                                })
                                .map(|endpoint| endpoint.address)
                        } else if network == peer.network {
                            peer.endpoints
                                .iter()
                                .find(|endpoint| {
                                    endpoint.id == endpoint_id
                                        && endpoint.subnet == subnet
                                        && cidr.contains(&endpoint.address)
                                })
                                .map(|endpoint| endpoint.address)
                        } else {
                            None
                        }
                    };
                let source_endpoint = endpoint_address(
                    &policy.source_network,
                    &policy.source_subnet,
                    policy.source_endpoint_id.as_deref(),
                    source.cidr,
                );
                let destination_endpoint = endpoint_address(
                    &policy.destination_network,
                    &policy.destination_subnet,
                    policy.destination_endpoint_id.as_deref(),
                    destination.cidr,
                );
                if (policy.source_endpoint_id.is_some() && source_endpoint.is_none())
                    || (policy.destination_endpoint_id.is_some() && destination_endpoint.is_none())
                {
                    continue;
                }
                let audit_endpoint_id = one_selected_endpoint(
                    policy.source_endpoint_id.as_deref(),
                    policy.destination_endpoint_id.as_deref(),
                )
                .filter(|id| {
                    let selected_network = if policy.source_endpoint_id.is_some() {
                        &policy.source_network
                    } else {
                        &policy.destination_network
                    };
                    if selected_network == &config.network.name {
                        policy_endpoints
                            .iter()
                            .filter(|endpoint| {
                                endpoint.network == config.network.name && endpoint.id == *id
                            })
                            .count()
                            == 1
                    } else {
                        peer.endpoints
                            .iter()
                            .filter(|endpoint| endpoint.id == *id)
                            .count()
                            == 1
                    }
                });
                let v4 = matches!(source.cidr, ipnet::IpNet::V4(_));
                if v4 != matches!(destination.cidr, ipnet::IpNet::V4(_)) {
                    continue;
                }
                let family = if v4 { "ip" } else { "ip6" };
                let source_match = source_endpoint
                    .map(|address| address.to_string())
                    .unwrap_or_else(|| source.cidr.to_string());
                let destination_match = destination_endpoint
                    .map(|address| address.to_string())
                    .unwrap_or_else(|| destination.cidr.to_string());
                let (protocol_match, protocol_ct) = match policy.protocol {
                    Protocol::Tcp => (Some("tcp"), Some("tcp")),
                    Protocol::Udp => (Some("udp"), Some("udp")),
                    Protocol::Icmp if v4 => (Some("ip protocol icmp"), Some("icmp")),
                    Protocol::Icmp => (Some("meta l4proto ipv6-icmp"), Some("ipv6-icmp")),
                    Protocol::Any => (None, None),
                };
                let mut selector = format!(
                    "{family} saddr {} {family} daddr {}",
                    source.cidr, destination.cidr
                );
                if let Some(address) = source_endpoint {
                    selector.push_str(&format!(" {family} saddr {address}"));
                }
                if let Some(address) = destination_endpoint {
                    selector.push_str(&format!(" {family} daddr {address}"));
                }
                if let Some(proto) = protocol_match {
                    selector.push_str(&format!(" {proto}"));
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
                let name = format!("peering:{}:{}", peer.network, policy.name);
                let decision_selector = format!("ct state new {selector}");
                if let Some(capture) = capture {
                    let protocol = match policy.protocol {
                        Protocol::Any => "any",
                        Protocol::Tcp => "tcp",
                        Protocol::Udp => "udp",
                        Protocol::Icmp => "icmp",
                    };
                    let decision = if matches!(action, PolicyAction::Allow) {
                        "allow"
                    } else {
                        "deny"
                    };
                    let ports = policy
                        .ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    let identity = format!(
                        "peering|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                        policy.source_network,
                        policy.source_subnet,
                        policy.destination_network,
                        policy.destination_subnet,
                        policy.source_endpoint_id.as_deref().unwrap_or("*"),
                        policy.destination_endpoint_id.as_deref().unwrap_or("*"),
                        protocol,
                        ports,
                        decision
                    );
                    rules.push(capture.log_rule_with_endpoint(
                        "forward",
                        &decision_selector,
                        &stable_policy_id(&identity),
                        decision,
                        audit_endpoint_id,
                    ));
                }
                if matches!(action, PolicyAction::Deny) {
                    rules.push(format!(
                        "add rule inet vnet forward {selector} counter drop comment {}",
                        nft_quote(&name)
                    ));
                    let mut reply = format!(
                        "ct state established ct direction reply ct original {family} saddr {} ct original {family} daddr {}",
                        source_match, destination_match
                    );
                    if let Some(protocol) = protocol_ct {
                        reply.push_str(&format!(" ct original protocol {protocol}"));
                    }
                    if let Some(proto) = protocol_match {
                        reply.push_str(&format!(" {proto}"));
                    }
                    append_policy_ports(&mut reply, "sport", &policy.ports);
                    if let Some(capture) = capture {
                        let sampled_reply =
                            format!("{reply} limit rate 10/second burst 50 packets");
                        let reply_identity = format!(
                            "peering|{}|{}|{}|{}|{}|{}|{}|{}|deny|reply_denied",
                            policy.source_network,
                            policy.source_subnet,
                            policy.destination_network,
                            policy.destination_subnet,
                            policy.source_endpoint_id.as_deref().unwrap_or("*"),
                            policy.destination_endpoint_id.as_deref().unwrap_or("*"),
                            match policy.protocol {
                                Protocol::Any => "any",
                                Protocol::Tcp => "tcp",
                                Protocol::Udp => "udp",
                                Protocol::Icmp => "icmp",
                            },
                            policy
                                .ports
                                .iter()
                                .map(u16::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        );
                        rules.push(capture.log_rule_with_endpoint(
                            "forward",
                            &sampled_reply,
                            &stable_policy_id(&reply_identity),
                            "reply_denied",
                            audit_endpoint_id,
                        ));
                    }
                    rules.push(format!(
                        "add rule inet vnet forward {reply} counter drop comment {}",
                        nft_quote(&format!("{name}:reply-deny"))
                    ));
                    continue;
                }
                rules.push(format!(
                    "add rule inet vnet forward ct state new {selector} counter accept comment {}",
                    nft_quote(&name)
                ));
                // As above, packet-level ports preserve policy without relying
                // on nftables conntrack port selectors.
                let mut established = format!(
                    "ct state established ct direction original ct original {family} saddr {} ct original {family} daddr {}",
                    source_match, destination_match
                );
                if let Some(proto) = protocol_ct {
                    established.push_str(&format!(" ct original protocol {proto}"));
                }
                if let Some(proto) = protocol_match {
                    established.push_str(&format!(" {proto}"));
                }
                append_policy_ports(&mut established, "dport", &policy.ports);
                rules.push(format!(
                    "add rule inet vnet forward {established} counter accept comment {}",
                    nft_quote(&format!("{name}:established"))
                ));
                let mut response = format!(
                    "ct state established ct direction reply ct original {family} saddr {} ct original {family} daddr {}",
                    source_match, destination_match
                );
                if let Some(proto) = protocol_ct {
                    response.push_str(&format!(" ct original protocol {proto}"));
                }
                if let Some(proto) = protocol_match {
                    response.push_str(&format!(" {proto}"));
                }
                append_policy_ports(&mut response, "sport", &policy.ports);
                rules.push(format!(
                    "add rule inet vnet forward {response} counter accept comment {}",
                    nft_quote(&format!("{name}:reply"))
                ));
            }
        }
    }

    const CLEAR_FORWARDING_GUARD: &str =
        "add table inet vnet_quarantine\ndelete table inet vnet_quarantine\n";

    fn firewall(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        router: &str,
        gateway: Option<&gateway::GatewayPlan>,
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<DecisionCaptureConfig>,
    ) -> Result<(), DataplaneError> {
        let script = match firewall_script_with_decision_capture(
            config,
            endpoints,
            policy_endpoints,
            gateway,
            peers,
            capture,
        ) {
            Err(DataplaneError::CaptureObserverLimit { .. }) => {
                firewall_script_with_policy_endpoints(
                    config,
                    endpoints,
                    policy_endpoints,
                    gateway,
                    peers,
                )?
            }
            result => result?,
        };
        checked_stdin("ip", &["netns", "exec", router, "nft", "-f", "-"], &script)?;
        Ok(())
    }

    fn firewall_script(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        gateway: Option<&gateway::GatewayPlan>,
        peers: &[vnet_core::PeeringNetworkSpec],
    ) -> Result<String, DataplaneError> {
        firewall_script_with_policy_endpoints(config, endpoints, endpoints, gateway, peers)
    }

    fn firewall_script_with_policy_endpoints(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        gateway: Option<&gateway::GatewayPlan>,
        peers: &[vnet_core::PeeringNetworkSpec],
    ) -> Result<String, DataplaneError> {
        firewall_script_with_decision_capture(
            config,
            endpoints,
            policy_endpoints,
            gateway,
            peers,
            None,
        )
    }

    type PolicyDecisionCapture = DecisionCaptureConfig;

    // The event schema carries one selected endpoint, not a source/destination
    // pair. Keep rules selecting both sides unattributed rather than choosing
    // a side implicitly. Resolution and uniqueness are checked by the caller.
    fn one_selected_endpoint<'a>(
        source: Option<&'a str>,
        destination: Option<&'a str>,
    ) -> Option<&'a str> {
        match (source, destination) {
            (Some(id), None) | (None, Some(id)) => Some(id),
            _ => None,
        }
    }

    impl PolicyDecisionCapture {
        fn log_rule(&self, chain: &str, selector: &str, policy_id: &str, decision: &str) -> String {
            self.log_rule_with_endpoint(chain, selector, policy_id, decision, None)
        }

        fn log_rule_with_endpoint(
            &self,
            chain: &str,
            selector: &str,
            policy_id: &str,
            decision: &str,
            endpoint_id: Option<&str>,
        ) -> String {
            let prefix = match endpoint_id.filter(|id| {
                id.len() == 32
                    && id
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            }) {
                Some(id) => format!("v2:{}:{policy_id}:{decision}:{id}", self.generation),
                None => format!("v1:{}:{policy_id}:{decision}", self.generation),
            };
            format!(
                "add rule inet vnet {chain} {selector} log group {} prefix {} snaplen 0 queue-threshold 1",
                self.group,
                nft_quote(&prefix)
            )
        }

        fn endpoint_anti_spoof_log_rule(&self, selector: &str, endpoint_id: &str) -> String {
            // Legacy or malformed endpoint identities must never become
            // user-supplied NFLOG prefix text or claimed attribution.
            self.log_rule_with_endpoint(
                "ingress",
                selector,
                "00000000000000000000000000000000",
                "anti_spoof",
                Some(endpoint_id),
            )
        }
    }

    fn stable_policy_id(selector: &str) -> String {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(selector.as_bytes());
        digest[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("")
    }

    fn firewall_script_with_decision_capture(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        gateway: Option<&gateway::GatewayPlan>,
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<PolicyDecisionCapture>,
    ) -> Result<String, DataplaneError> {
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
        script.push_str(
            "add rule inet vnet input iifname \"lo\" accept comment \"vnet router loopback\"\n",
        );
        script.push_str(
            "add rule inet vnet input ct state established,related accept comment \"vnet router initiated replies\"\n",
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
            if endpoint.attachment == EndpointAttachment::VmTap {
                vm_tap::append_ingress(&mut script, endpoint)?;
            } else if endpoint.address.is_ipv4() {
                let (_, transit, _) = transit_pair(endpoint)?;
                if let Some(capture) = &capture {
                    script.push_str(&capture.endpoint_anti_spoof_log_rule(
                        &format!(
                            "iifname {rif} ip saddr != {} ip saddr != {transit}",
                            endpoint.address
                        ),
                        &endpoint.id,
                    ));
                    script.push('\n');
                }
                script.push_str(&format!("add rule inet vnet ingress iifname {rif} ip saddr != {} ip saddr != {transit} drop comment \"vnet anti-spoof\"\n", endpoint.address));
            } else {
                let (_, transit, _) = transit_pair(endpoint)?;
                if let Some(capture) = &capture {
                    script.push_str(&capture.endpoint_anti_spoof_log_rule(
                        &format!(
                            "iifname {rif} ip6 saddr != {} ip6 saddr != {transit} ip6 saddr != fe80::/10 ip6 saddr != ::",
                            endpoint.address
                        ),
                        &endpoint.id,
                    ));
                    script.push('\n');
                }
                script.push_str(&format!("add rule inet vnet ingress iifname {rif} ip6 saddr != {} ip6 saddr != {transit} ip6 saddr != fe80::/10 ip6 saddr != :: drop comment \"vnet anti-spoof\"\n", endpoint.address));
            }
        }
        // Explicit denies are evaluated before all allows. The chain's drop policy
        // denies unmatched traffic. Replies match the original authorized tuple,
        // so deleting an allow rule also blocks replies on existing flows.
        let mut subnet_observers = std::collections::BTreeMap::new();
        for action in [PolicyAction::Deny, PolicyAction::Allow] {
            if matches!(action, PolicyAction::Allow)
                && let Some(plan) = gateway
            {
                gateway::append_nft(&mut script, plan, endpoints, router_if);
            }
            let mut rules = Vec::new();
            append_policy_rules(
                &mut rules,
                config,
                policy_endpoints,
                &action,
                capture.as_ref(),
                &mut subnet_observers,
            )?;
            append_peering_policy_rules(
                &mut rules,
                config,
                policy_endpoints,
                peers,
                &action,
                capture.as_ref(),
            );
            for rule in rules {
                script.push_str(&rule);
                script.push('\n');
            }
        }
        if let Some(capture) = capture {
            script.push_str(&capture.log_rule(
                "forward",
                "ct state new",
                "00000000000000000000000000000000",
                "deny",
            ));
            script.push('\n');
            // The inet forward chain already drops unmatched IPv4 and IPv6
            // traffic. Observing it must not introduce another verdict.
        }
        if let Some(capture) = capture {
            script = capture::expand_sources(
                capture,
                script,
                config,
                endpoints,
                policy_endpoints,
                &subnet_observers,
            )?;
        }
        Ok(script)
    }

    /// Validate endpoint allocations without changing network state.
    pub fn validate_endpoints(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<(), DataplaneError> {
        use std::collections::HashSet;
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut addresses = HashSet::new();
        let mut transit_addresses = HashSet::new();
        for endpoint in endpoints {
            vnet_core::validate_name(&endpoint.name)
                .map_err(|error| DataplaneError::InvalidEndpoint(error.to_string()))?;
            if endpoint.attachment == EndpointAttachment::VmTap {
                vm_tap::identity(endpoint)?;
            }
            if endpoint.id.is_empty() {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "missing ID for {}",
                    endpoint.name
                )));
            }
            if !ids.insert(&endpoint.id) {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "duplicate endpoint ID {}",
                    endpoint.id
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

    fn prepare(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<Option<dns_owner::Replacement>, DataplaneError> {
        vnet_core::validate_config(config)
            .map_err(|e| DataplaneError::InvalidEndpoint(e.to_string()))?;
        validate_endpoints(config, endpoints)?;
        config
            .dns
            .as_ref()
            .filter(|dns| dns.enabled)
            .map(|dns| dns_registry(config, endpoints, dns))
            .transpose()
    }

    fn validate_policy_endpoints(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<(), DataplaneError> {
        use std::collections::HashSet;
        let mut ids = HashSet::new();
        let mut addresses = HashSet::new();
        for endpoint in endpoints {
            if endpoint.id.len() != 32
                || !endpoint
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "invalid policy endpoint ID for {}",
                    endpoint.name
                )));
            }
            if endpoint.network != config.network.name {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "policy endpoint {} belongs to network {}, not {}",
                    endpoint.name, endpoint.network, config.network.name
                )));
            }
            if !ids.insert(&endpoint.id) || !addresses.insert(endpoint.address) {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "duplicate policy endpoint identity or address for {}",
                    endpoint.name
                )));
            }
            vnet_core::validate_name(&endpoint.name)
                .map_err(|error| DataplaneError::InvalidEndpoint(error.to_string()))?;
            let subnet = config
                .subnets
                .iter()
                .find(|subnet| subnet.name == endpoint.subnet)
                .ok_or_else(|| {
                    DataplaneError::InvalidEndpoint(format!(
                        "policy endpoint {} references unknown subnet {}",
                        endpoint.name, endpoint.subnet
                    ))
                })?;
            address_in_subnet(endpoint.address, subnet.cidr)
                .map_err(|error| DataplaneError::InvalidEndpoint(error.to_string()))?;
        }
        Ok(())
    }

    pub fn reconcile(config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<(), DataplaneError> {
        let registry = prepare(config, endpoints)?;
        let _lock = network_writer_lock(&config.network.name)?;
        authority::ensure_local_allowed(&config.network.name)?;
        reconcile_locked(config, endpoints, endpoints, &[], &[], None, registry)
    }

    pub(super) fn reconcile_held(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        removed: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
    ) -> Result<(), DataplaneError> {
        reconcile_held_with_capture(config, endpoints, policy_endpoints, removed, peers, None)
    }

    pub(super) fn reconcile_held_with_capture(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        removed: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<DecisionCaptureConfig>,
    ) -> Result<(), DataplaneError> {
        validate_policy_endpoints(config, policy_endpoints)?;
        reconcile_locked(
            config,
            endpoints,
            policy_endpoints,
            removed,
            peers,
            capture,
            prepare(config, endpoints)?,
        )
    }

    enum EndpointRemoval<'a> {
        Vm(vm_tap::Removal<'a>),
        Other(&'a Endpoint),
    }

    impl<'a> EndpointRemoval<'a> {
        fn prepare(endpoints: &'a [Endpoint]) -> Result<Vec<Self>, DataplaneError> {
            endpoints
                .iter()
                .map(|ep| match ep.attachment {
                    EndpointAttachment::VmTap => vm_tap::Removal::prepare(ep).map(Self::Vm),
                    _ => Ok(Self::Other(ep)),
                })
                .collect()
        }

        fn remove(self) -> Result<(), DataplaneError> {
            match self {
                Self::Vm(removal) => removal.remove(),
                Self::Other(ep) => remove_endpoint_locked(ep),
            }
        }
    }

    fn reconcile_locked(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        removed: &[Endpoint],
        peers: &[vnet_core::PeeringNetworkSpec],
        capture: Option<DecisionCaptureConfig>,
        registry: Option<dns_owner::Replacement>,
    ) -> Result<(), DataplaneError> {
        // Namespace and router-link names are stable for a network/endpoint
        // name. A recreated endpoint can therefore share kernel names with an
        // older incarnation whose authority tombstone is still being
        // acknowledged. Never apply that old tombstone to the live endpoint.
        let superseded = |old: &Endpoint| {
            old.attachment == EndpointAttachment::Namespace
                && endpoints.iter().any(|current| {
                    current.attachment == EndpointAttachment::Namespace
                        && current.network == old.network
                        && current.name == old.name
                        && current.id != old.id
                })
        };
        let active_removals = removed
            .iter()
            .filter(|endpoint| !superseded(endpoint))
            .cloned()
            .collect::<Vec<_>>();
        let removals = EndpointRemoval::prepare(&active_removals)?;
        let router = router_namespace_name(&config.network.name);
        ensure_namespace(&router)?;
        disable_forwarding(&router)?;
        reconcile_docker_dns_address(config, endpoints, &router)?;
        reconcile_docker_subnet_gateways(config, endpoints, &router)?;
        let gateway = gateway::build(config, endpoints)?;
        if let Some(gateway) = &gateway {
            gateway::attest(&router, &config.network.name, gateway)?;
        }
        for removal in removals {
            removal.remove()?;
        }
        firewall(
            config,
            endpoints,
            policy_endpoints,
            &router,
            gateway.as_ref(),
            peers,
            capture,
        )?;
        for endpoint in endpoints {
            match endpoint.attachment {
                EndpointAttachment::Namespace => {
                    ensure_namespace(&endpoint_name(endpoint))?;
                    ensure_link(endpoint, &router, config.network.cidr)?;
                    reconcile_peering_endpoint_routes(endpoint, peers)?;
                }
                EndpointAttachment::Docker => {
                    let dns_source =
                        config.dns.as_ref().is_some_and(|dns| dns.enabled).then(|| {
                            if endpoint.address.is_ipv4() {
                                IpAddr::V4(vnet_core::DOCKER_DNS_IPV4)
                            } else {
                                IpAddr::V6(vnet_core::DOCKER_DNS_IPV6)
                            }
                        });
                    ensure_docker_link(endpoint, dns_source)?
                }
                EndpointAttachment::VmTap => {
                    vm_tap::ensure_vm_tap_endpoint(config, endpoint)?;
                    vm_tap::reconcile_neighbors(config, endpoint, endpoints)?;
                }
            }
        }
        gateway::reconcile_endpoint_routes(
            gateway.as_ref(),
            &endpoints
                .iter()
                .filter(|endpoint| namespace_endpoint(endpoint))
                .cloned()
                .collect::<Vec<_>>(),
        )?;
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

    #[derive(serde::Deserialize)]
    struct LinkInfo {
        ifname: String,
        ifindex: Option<u32>,
        #[serde(alias = "link_index")]
        iflink: Option<u32>,
        flags: Option<Vec<String>>,
        linkinfo: Option<LinkKind>,
        ifalias: Option<String>,
    }

    #[derive(serde::Deserialize)]
    struct LinkKind {
        info_kind: Option<String>,
    }

    fn inspect_link(
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Option<LinkInfo>, DataplaneError> {
        let mut command = network_command("ip");
        command.args(["-d", "-j"]);
        if let Some(namespace) = namespace {
            command.args(["-n", namespace]);
        }
        let output = command.args(["link", "show", "dev", name]).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("does not exist") || stderr.contains("Cannot find device") {
                return Ok(None);
            }
            return Err(DataplaneError::Command {
                program: "ip".into(),
                arguments: format!("-d -j link show dev {name}"),
                code: output.status.code(),
                stderr: stderr.trim().into(),
            });
        }
        let mut links: Vec<LinkInfo> = serde_json::from_slice(&output.stdout).map_err(|e| {
            DataplaneError::InvalidEndpoint(format!("cannot inspect interface {name}: {e}"))
        })?;
        if links.len() != 1 || links[0].ifname != name {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "unexpected interface inventory for {name}"
            )));
        }
        Ok(links.pop())
    }

    fn link_is_veth(namespace: Option<&str>, name: &str) -> Result<bool, DataplaneError> {
        Ok(inspect_link(namespace, name)?
            .and_then(|link| link.linkinfo)
            .and_then(|kind| kind.info_kind)
            .as_deref()
            == Some("veth"))
    }

    fn link_alias_matches(
        namespace: Option<&str>,
        name: &str,
        expected_alias: &str,
    ) -> Result<bool, DataplaneError> {
        Ok(inspect_link(namespace, name)?
            .is_some_and(|link| link.ifalias.as_deref() == Some(expected_alias)))
    }

    fn native_link_alias(endpoint: &Endpoint) -> String {
        format!(
            "vnet:endpoint:{:016x}",
            hash(&[&endpoint.network, &endpoint.name])
        )
    }

    fn link_infos_are_veth_peers(first: &LinkInfo, second: &LinkInfo) -> bool {
        if first
            .linkinfo
            .as_ref()
            .and_then(|kind| kind.info_kind.as_deref())
            != Some("veth")
            || second
                .linkinfo
                .as_ref()
                .and_then(|kind| kind.info_kind.as_deref())
                != Some("veth")
        {
            return false;
        }
        match (first.ifindex, first.iflink, second.ifindex, second.iflink) {
            (Some(first_index), Some(first_link), Some(second_index), Some(second_link)) => {
                first_link == second_index && second_link == first_index
            }
            _ => false,
        }
    }

    fn veth_pair_exists(
        first_namespace: Option<&str>,
        first_name: &str,
        second_namespace: Option<&str>,
        second_name: &str,
    ) -> Result<bool, DataplaneError> {
        let Some(first) = inspect_link(first_namespace, first_name)? else {
            return Ok(false);
        };
        let Some(second) = inspect_link(second_namespace, second_name)? else {
            return Ok(false);
        };
        Ok(link_infos_are_veth_peers(&first, &second))
    }

    fn namespace_links(namespace: &str) -> Result<Vec<LinkInfo>, DataplaneError> {
        let output = checked("ip", &["-j", "-n", namespace, "link", "show"])?;
        serde_json::from_slice(&output.stdout).map_err(|error| {
            DataplaneError::InvalidEndpoint(format!(
                "cannot inspect interfaces in {namespace}: {error}"
            ))
        })
    }

    fn namespace_names() -> Result<HashSet<String>, DataplaneError> {
        let output = checked("ip", &["netns", "list"])?;
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .map(str::to_owned)
            .collect())
    }

    fn paired_endpoint_links(
        router_links: &[LinkInfo],
        endpoint_links: &[LinkInfo],
        router_interface: &str,
    ) -> bool {
        let endpoint = endpoint_links.iter().find(|link| link.ifname == "eth0");
        let router = router_links
            .iter()
            .find(|link| link.ifname == router_interface);
        match (router, endpoint) {
            (Some(router), Some(endpoint)) => {
                router.iflink == endpoint.ifindex
                    && endpoint.iflink == router.ifindex
                    && router
                        .flags
                        .as_ref()
                        .is_some_and(|flags| flags.iter().any(|f| f == "UP"))
                    && endpoint
                        .flags
                        .as_ref()
                        .is_some_and(|flags| flags.iter().any(|f| f == "UP"))
            }
            _ => false,
        }
    }

    pub(super) fn endpoints_ready(
        network: &str,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        let router = router_namespace_name(network);
        let namespaces = namespace_names()?;
        if !namespaces.contains(&router) {
            return Ok(false);
        }
        let router_links = namespace_links(&router)?;
        for endpoint in endpoints {
            if endpoint.network != network {
                return Err(DataplaneError::InvalidEndpoint(endpoint.name.clone()));
            }
            if endpoint.attachment == EndpointAttachment::VmTap {
                if !vm_tap::ready(endpoint)? {
                    return Ok(false);
                }
                continue;
            }
            if endpoint.attachment == EndpointAttachment::Docker {
                if !docker_router_ready(endpoint)? {
                    return Ok(false);
                }
                continue;
            }
            let namespace = endpoint_name(endpoint);
            if !namespaces.contains(&namespace) {
                return Ok(false);
            }
            let endpoint_links = namespace_links(&namespace)?;
            if !paired_endpoint_links(&router_links, &endpoint_links, &router_if(endpoint)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn endpoint_addresses_ready(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        for endpoint in endpoints {
            if endpoint.attachment == EndpointAttachment::VmTap {
                if !vm_tap::ready(endpoint)? {
                    return Ok(false);
                }
                continue;
            }
            if endpoint.attachment == EndpointAttachment::Docker {
                if !docker_router_ready(endpoint)? {
                    return Ok(false);
                }
                // After Join, Docker owns the sandbox-side link and its
                // workload address. We attest the router half here; the
                // remote driver protocol does not give vNET a safe, durable
                // namespace handle for auditing the container half.
                if link_exists(None, &peer_if(endpoint)) {
                    let addresses =
                        checked("ip", &["-j", "addr", "show", "dev", &peer_if(endpoint)])?;
                    if !docker_link_addresses_match(endpoint, &addresses.stdout, false)? {
                        return Ok(false);
                    }
                }
                continue;
            }
            let namespace = endpoint_name(endpoint);
            if !namespace_names()?.contains(&namespace) {
                return Ok(false);
            }
            let output = checked(
                "ip",
                &["-j", "-n", &namespace, "addr", "show", "dev", "eth0"],
            )?;
            if !endpoint_addresses_match(endpoint, &output.stdout)? {
                return Ok(false);
            }
        }
        // Validate subnet references while here so malformed desired state fails
        // closed instead of being mistaken for a healthy endpoint.
        for endpoint in endpoints {
            if endpoint.network != config.network.name
                || !config
                    .subnets
                    .iter()
                    .any(|subnet| subnet.name == endpoint.subnet)
            {
                return Err(DataplaneError::InvalidEndpoint(endpoint.name.clone()));
            }
        }
        Ok(true)
    }

    fn endpoint_addresses_match(
        endpoint: &Endpoint,
        inventory: &[u8],
    ) -> Result<bool, DataplaneError> {
        let links: Vec<serde_json::Value> = serde_json::from_slice(inventory).map_err(|error| {
            DataplaneError::InvalidEndpoint(format!("invalid address inventory: {error}"))
        })?;
        let Some(link) = links.iter().find(|link| link["ifname"] == "eth0") else {
            return Ok(false);
        };
        let Some(addresses) = link["addr_info"].as_array() else {
            return Ok(false);
        };
        let (_, endpoint_transit, transit_prefix) = transit_pair(endpoint)?;
        let host_prefix = if endpoint.address.is_ipv4() { 32 } else { 128 };
        let has_address = |address: std::net::IpAddr, prefix: u8| {
            addresses.iter().any(|item| {
                item["local"].as_str() == Some(&address.to_string())
                    && item["prefixlen"].as_u64() == Some(u64::from(prefix))
            })
        };
        Ok(has_address(endpoint.address, host_prefix)
            && has_address(endpoint_transit, transit_prefix))
    }

    pub(super) fn endpoint_routes_ready(
        network: &str,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        let router = router_namespace_name(network);
        if !namespace_names()?.contains(&router) {
            return Ok(false);
        }
        let routes = |family| {
            checked(
                "ip",
                &[
                    "-j", family, "-n", &router, "route", "show", "table", "main",
                ],
            )
            .map(|output| output.stdout)
        };
        let routes_v4 = routes("-4")?;
        let routes_v6 = routes("-6")?;
        endpoint_routes_match(endpoints, &routes_v4, &routes_v6)
    }

    pub(super) fn endpoint_network_routes_ready(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        for endpoint in endpoints {
            if endpoint.network != config.network.name {
                return Err(DataplaneError::InvalidEndpoint(endpoint.name.clone()));
            }
            if endpoint.attachment == EndpointAttachment::VmTap {
                if !vm_tap::network_ready(config, endpoint, endpoints)? {
                    return Ok(false);
                }
                continue;
            }
            if endpoint.attachment == EndpointAttachment::Docker {
                continue;
            }
            let namespace = endpoint_name(endpoint);
            let family = if endpoint.address.is_ipv4() {
                "-4"
            } else {
                "-6"
            };
            let output = checked(
                "ip",
                &[
                    "-j", "-n", &namespace, family, "route", "show", "table", "main",
                ],
            )?;
            if !endpoint_network_route_matches(endpoint, config.network.cidr, &output.stdout)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn endpoint_network_route_matches(
        endpoint: &Endpoint,
        subnet: ipnet::IpNet,
        inventory: &[u8],
    ) -> Result<bool, DataplaneError> {
        let routes: Vec<serde_json::Value> =
            serde_json::from_slice(inventory).map_err(|error| {
                DataplaneError::Authority(format!("invalid endpoint route inventory: {error}"))
            })?;
        let (router_transit, _, _) = transit_pair(endpoint)?;
        let wanted_dst = subnet.to_string();
        let matches = routes
            .iter()
            .filter(|route| {
                route["dst"].as_str() == Some(wanted_dst.as_str())
                    && route["dev"].as_str() == Some("eth0")
                    && route["gateway"].as_str() == Some(&router_transit.to_string())
                    && route["prefsrc"].as_str() == Some(&endpoint.address.to_string())
            })
            .count();
        Ok(matches == 1)
    }

    fn endpoint_routes_match(
        endpoints: &[Endpoint],
        routes_v4: &[u8],
        routes_v6: &[u8],
    ) -> Result<bool, DataplaneError> {
        let parsed_v4: serde_json::Value = serde_json::from_slice(routes_v4).map_err(|error| {
            DataplaneError::Authority(format!("invalid IPv4 router route inventory: {error}"))
        })?;
        let parsed_v6: serde_json::Value = serde_json::from_slice(routes_v6).map_err(|error| {
            DataplaneError::Authority(format!("invalid IPv6 router route inventory: {error}"))
        })?;
        for endpoint in endpoints {
            let family = if endpoint.address.is_ipv4() {
                &parsed_v4
            } else {
                &parsed_v6
            };
            let prefix = if endpoint.address.is_ipv4() { 32 } else { 128 };
            let destination = format!("{}/{prefix}", endpoint.address);
            let host_destination = endpoint.address.to_string();
            let matches = family
                .as_array()
                .ok_or_else(|| DataplaneError::Authority("invalid router route inventory".into()))?
                .iter()
                .filter(|route| {
                    route
                        .get("dst")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|dst| dst == destination || dst == host_destination)
                })
                .collect::<Vec<_>>();
            if matches.len() != 1
                || matches[0].get("dev").and_then(serde_json::Value::as_str)
                    != Some(router_if(endpoint).as_str())
                || matches[0]
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|kind| kind != "unicast")
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn gateway_ready(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, DataplaneError> {
        let plan = gateway::build(config, endpoints)?;
        let router = router_namespace_name(&config.network.name);
        if !std::path::Path::new("/run/netns")
            .join(&router)
            .try_exists()?
        {
            return Ok(false);
        }
        gateway::ready(&router, config, plan.as_ref(), endpoints)
    }

    pub fn remove_endpoint(endpoint: &Endpoint) -> Result<(), DataplaneError> {
        let _lock = network_writer_lock(&endpoint.network)?;
        authority::ensure_local_allowed(&endpoint.network)?;
        remove_endpoint_locked(endpoint)
    }

    pub(super) fn remove_endpoint_locked(endpoint: &Endpoint) -> Result<(), DataplaneError> {
        if endpoint.attachment == EndpointAttachment::VmTap {
            return vm_tap::remove_vm_tap_endpoint(endpoint);
        }
        let mounts = std::path::Path::new("/run/netns");
        if endpoint.attachment == EndpointAttachment::Docker {
            remove_docker_endpoint_links(endpoint)?;
        } else {
            remove_resolver(endpoint)?;
            let ns = endpoint_name(endpoint);
            if mounts.join(&ns).try_exists()? && !remove_unmounted_namespace_placeholder(&ns)? {
                checked("ip", &["netns", "del", &ns])?;
            }
        }
        let router = router_namespace_name(&endpoint.network);
        if endpoint.attachment == EndpointAttachment::Namespace
            && mounts.join(&router).try_exists()?
        {
            // A workload may still pin the deleted endpoint namespace. Query
            // the full link list so an inventory error cannot look like absence.
            let rif = router_if(endpoint);
            let present = || -> Result<bool, DataplaneError> {
                #[derive(serde::Deserialize)]
                struct Link {
                    ifname: String,
                }
                let inventory = checked("ip", &["-j", "-n", &router, "link", "show"])?;
                let links: Vec<Link> = serde_json::from_slice(&inventory.stdout).map_err(|e| {
                    DataplaneError::InvalidEndpoint(format!(
                        "cannot inspect interfaces in {router}: {e}"
                    ))
                })?;
                Ok(links.iter().any(|link| link.ifname == rif))
            };
            if present()?
                && let Err(error) = checked("ip", &["-n", &router, "link", "del", "dev", &rif])
                && present()?
            {
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn remove_network(network: &str, endpoints: &[Endpoint]) -> Result<(), DataplaneError> {
        NetworkWriter::acquire(network)?.remove_network(endpoints)
    }

    pub(super) fn remove_network_locked(
        network: &str,
        endpoints: &[Endpoint],
    ) -> Result<(), DataplaneError> {
        if let Some(foreign) = endpoints.iter().find(|e| e.network != network) {
            return Err(DataplaneError::InvalidEndpoint(foreign.name.clone()));
        }
        let removals = EndpointRemoval::prepare(endpoints)?;
        let router = router_namespace_name(network);
        let router_path = std::path::Path::new("/run/netns").join(&router);
        let mut router_exists = router_path.try_exists()?;
        if router_exists && remove_unmounted_namespace_placeholder(&router)? {
            router_exists = false;
        }
        if router_exists {
            disable_forwarding(&router)?;
        }
        dns_owner::stop(network)?;
        for removal in removals {
            removal.remove()?;
        }
        if router_exists {
            checked("ip", &["netns", "del", &router])?;
        }
        Ok(())
    }

    pub fn endpoint_namespace(endpoint: &Endpoint) -> String {
        endpoint_name(endpoint)
    }

    pub fn run_in_endpoint(endpoint: &Endpoint, command: &[String]) -> Result<i32, DataplaneError> {
        NetworkWriter::acquire(&endpoint.network)?.run(endpoint, command)
    }

    pub(super) fn run_held(
        writer: NetworkWriter<'_>,
        endpoint: &Endpoint,
        command: &[String],
    ) -> Result<i32, DataplaneError> {
        if endpoint.attachment != EndpointAttachment::Namespace {
            return Err(DataplaneError::InvalidEndpoint(
                "vnet run cannot launch into a Docker-managed sandbox".into(),
            ));
        }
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
        use std::{
            io::Read,
            os::unix::{fs::MetadataExt, net::UnixStream},
            time::Duration,
        };
        let ns = endpoint_name(endpoint);
        let namespace = fs::File::open(std::path::Path::new("/run/netns").join(&ns))?;
        let (mut parent, child_ready) = UnixStream::pair()?;
        parent.set_read_timeout(Some(Duration::from_secs(5)))?;
        parent.set_write_timeout(Some(Duration::from_secs(5)))?;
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
            "/bin/sh",
            "-c",
            r#"printf R >&3 && IFS= read -r ack <&3 && [ "$ack" = entered ] || exit 125
exec 3>&-
exec "$@""#,
            "vnet-launch",
        ]);
        process.args(command);
        // Keep interactive workloads in the caller's foreground group so they
        // retain normal terminal behavior. Noninteractive workloads get their
        // own process group so shutdown signals also reach child processes.
        if !std::io::stdin().is_terminal() {
            process.process_group(0);
        }
        let ready_fd = child_ready.as_raw_fd();
        // SAFETY: only async-signal-safe descriptor operations run between
        // fork and exec. The parent keeps child_ready open through spawn.
        unsafe {
            process.pre_exec(move || {
                let result = if ready_fd == 3 {
                    libc::fcntl(3, libc::F_SETFD, 0)
                } else {
                    libc::dup2(ready_fd, 3)
                };
                if result == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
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
        drop(child_ready);
        // The wrapper blocks inside the capability-dropped child while we
        // compare its namespace with the file pinned before spawn. Only then
        // may it exec the user's argv and the network writer be released.
        let entered = (|| -> io::Result<()> {
            let mut mark = [0; 1];
            parent.read_exact(&mut mark)?;
            let actual = fs::metadata(format!("/proc/{}/ns/net", child.id()))?;
            let expected = namespace.metadata()?;
            if mark != *b"R" || (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
                return Err(io::Error::other(
                    "workload did not enter the pinned endpoint namespace",
                ));
            }
            parent.write_all(b"entered\n")
        })();
        if let Err(error) = entered {
            drop(parent);
            let _ = child.kill();
            let _ = child.wait();
            return Err(DataplaneError::Command {
                program: "ip netns exec".into(),
                arguments: ns,
                code: None,
                stderr: format!("namespace entry handshake failed: {error}"),
            });
        }
        drop(parent);
        drop(namespace);
        drop(writer);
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
        mod dns_process;
        use super::*;
        use ipnet::IpNet;
        use std::{net::IpAddr, str::FromStr};
        use vnet_core::{
            DnsSpec, EndpointAttachment, NetworkSpec, PolicyAction, PolicySpec, Protocol,
            SubnetSpec,
        };

        #[test]
        fn namespace_placeholder_cleanup_only_accepts_empty_unmounted_regular_files() {
            use std::{
                os::unix::fs::{MetadataExt, symlink},
                sync::atomic::{AtomicU64, Ordering},
            };

            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "vnet-netns-placeholder-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            let empty = root.join("empty");
            fs::File::create(&empty).unwrap();
            let owner = fs::metadata(&empty).unwrap().uid();
            assert!(namespace_placeholder_is_unmounted_file(&empty, owner, "").unwrap());
            assert!(
                !namespace_placeholder_is_unmounted_file(
                    &empty,
                    owner,
                    &format!("1 0 0:1 / {} rw - tmpfs tmpfs rw", empty.display())
                )
                .unwrap()
            );
            fs::write(&empty, b"not empty").unwrap();
            assert!(!namespace_placeholder_is_unmounted_file(&empty, owner, "").unwrap());

            let target = root.join("target");
            fs::File::create(&target).unwrap();
            let link = root.join("link");
            symlink(&target, &link).unwrap();
            assert!(!namespace_placeholder_is_unmounted_file(&link, owner, "").unwrap());
            fs::remove_dir_all(root).unwrap();
        }

        #[test]
        fn doctor_explains_unsupported_peer_pidfd_paths() {
            let (available, detail) =
                peer_pidfd_diagnostic(Err(std::io::Error::from(std::io::ErrorKind::Unsupported)));
            assert!(!available);
            assert!(detail.contains("local privileged helper"));
            assert!(detail.contains("cross-process DNS"));
            assert!(detail.contains("Linux 6.5"));
        }

        #[test]
        #[ignore = "requires root and iproute2"]
        fn ensure_namespace_recovers_an_interrupted_empty_placeholder() {
            let name = format!("vnet-e-placeholder-{}", std::process::id());
            fs::create_dir_all("/run/netns").unwrap();
            let path = std::path::Path::new("/run/netns").join(&name);
            let _ = checked("ip", &["netns", "del", &name]);
            let _ = fs::remove_file(&path);
            fs::File::create(&path).unwrap();

            ensure_namespace(&name).unwrap();
            assert!(ns_exists(&name));
            checked("ip", &["netns", "del", &name]).unwrap();
        }

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn remove_network_recovers_an_interrupted_router_placeholder() {
            let network = format!("placeholder-recovery-{}", std::process::id());
            let router = router_namespace_name(&network);
            fs::create_dir_all("/run/netns").unwrap();
            let path = std::path::Path::new("/run/netns").join(&router);
            let _ = checked("ip", &["netns", "del", &router]);
            let _ = fs::remove_file(&path);
            fs::File::create(&path).unwrap();

            remove_network(&network, &[]).unwrap();
            assert!(!path.exists());
        }

        #[test]
        #[ignore = "requires root and iproute2"]
        fn remove_endpoint_recovers_an_interrupted_empty_placeholder() {
            let network = format!("endpoint-placeholder-{}", std::process::id());
            let (_, endpoint) = fixture(network);
            let name = endpoint_name(&endpoint);
            fs::create_dir_all("/run/netns").unwrap();
            let path = std::path::Path::new("/run/netns").join(&name);
            let _ = checked("ip", &["netns", "del", &name]);
            let _ = fs::remove_file(&path);
            fs::File::create(&path).unwrap();

            remove_endpoint(&endpoint).unwrap();
            assert!(!path.exists());
        }

        #[test]
        #[ignore = "requires the packaged helper capability profile and the test ip shim"]
        fn helper_utility_capabilities() {
            // The shell harness supplies a trusted ip shim which independently
            // verifies all five capability sets inside each executed utility.
            restrict_helper_utilities();
            checked("ip", &["check"]).unwrap();
            checked_stdin_with("ip", &["check-stdin"], || Ok("probe")).unwrap();
            assert!(ns_exists("capability-probe"));
            assert!(link_exists(None, "probe"));
            assert!(link_exists(Some("capability-probe"), "probe"));
        }

        pub(super) fn fixture(network: String) -> (NetworkConfig, Endpoint) {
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
                peering_policies: vec![],
                dns: None,
                gateway: None,
            };
            let endpoint = Endpoint {
                id: "recovery-endpoint".into(),
                network: network.clone(),
                subnet: "workload".into(),
                name: "worker".into(),
                address: IpAddr::from_str("10.211.1.2").unwrap(),
                attachment: EndpointAttachment::Namespace,
                mac: None,
                domain_uuid: None,
            };
            (config, endpoint)
        }

        struct TestNamespace(String);

        impl Drop for TestNamespace {
            fn drop(&mut self) {
                let _ = Command::new("ip").args(["netns", "del", &self.0]).status();
            }
        }

        #[test]
        fn endpoint_route_health_requires_exact_host_route_on_managed_veth() {
            let (_, endpoint) = fixture("route-health".into());
            let dev = router_if(&endpoint);
            let correct = format!(r#"[{{"dst":"10.211.1.2/32","dev":"{dev}"}}]"#);
            let missing = "[]";
            let wrong_device = r#"[{"dst":"10.211.1.2/32","dev":"eth0"}]"#;
            let wrong_route_type =
                format!(r#"[{{"dst":"10.211.1.2/32","dev":"{dev}","type":"blackhole"}}]"#);

            assert!(
                endpoint_routes_match(std::slice::from_ref(&endpoint), correct.as_bytes(), b"[]")
                    .unwrap()
            );
            assert!(
                !endpoint_routes_match(std::slice::from_ref(&endpoint), missing.as_bytes(), b"[]")
                    .unwrap()
            );
            assert!(
                !endpoint_routes_match(
                    std::slice::from_ref(&endpoint),
                    wrong_device.as_bytes(),
                    b"[]"
                )
                .unwrap()
            );
            assert!(
                !endpoint_routes_match(&[endpoint], wrong_route_type.as_bytes(), b"[]").unwrap()
            );

            let (config, endpoint) = fixture("endpoint-route-health".into());
            let network = config.network.cidr;
            let (router_transit, _, _) = transit_pair(&endpoint).unwrap();
            let expected = format!(
                r#"[{{"dst":"{network}","dev":"eth0","gateway":"{router_transit}","prefsrc":"{}"}}]"#,
                endpoint.address
            );
            assert!(
                endpoint_network_route_matches(&endpoint, network, expected.as_bytes()).unwrap()
            );
            assert!(!endpoint_network_route_matches(&endpoint, network, b"[]").unwrap());
        }

        #[test]
        fn docker_attachment_requires_exact_snapshot_membership_and_returns_derived_info() {
            let (config, mut endpoint) = fixture("docker-contract".into());
            endpoint.attachment = EndpointAttachment::Docker;
            let expected = DockerJoinInfo {
                source_interface: peer_if(&endpoint),
                gateway: transit_pair(&endpoint).unwrap().0,
            };
            assert_eq!(expected.source_interface, peer_if(&endpoint));
            assert_eq!(expected.gateway, transit_pair(&endpoint).unwrap().0);
            assert_ne!(expected.source_interface, endpoint.name);
            assert_ne!(expected.gateway, endpoint.address);

            let namespace_endpoint = Endpoint {
                attachment: EndpointAttachment::Namespace,
                ..endpoint.clone()
            };
            assert_ne!(namespace_endpoint, endpoint);
            assert!(validate_endpoints(&config, &[endpoint.clone()]).is_ok());
        }

        #[test]
        #[ignore = "requires root, iproute2, nftables, and network namespace support"]
        fn docker_attachment_reconciles_and_removes_peer_after_sandbox_move() {
            let network = format!("docker-attach-{}", std::process::id());
            let (mut config, mut endpoint) = fixture(network.clone());
            endpoint.id = "00000000000000000000000000000021".into();
            config.dns = Some(DnsSpec {
                enabled: true,
                domain: "test.vnet.internal".into(),
                forwarding: Vec::new(),
            });
            endpoint.attachment = EndpointAttachment::Docker;
            let endpoints = [endpoint.clone()];
            let host_forwarding = forwarding(None);
            let host_firewall = checked("nft", &["-s", "list", "ruleset"]).unwrap().stdout;
            let router = router_namespace_name(&network);
            let rif = router_if(&endpoint);
            let peer = peer_if(&endpoint);

            let writer = NetworkWriter::acquire(&network).unwrap();
            assert!(
                writer
                    .attach_docker_endpoint(&config, &[], &endpoint)
                    .is_err()
            );
            let join = writer
                .attach_docker_endpoint(&config, &endpoints, &endpoint)
                .unwrap();
            assert_eq!(join.source_interface, peer);
            assert_eq!(
                join.gateway,
                subnet_gateway_address(config.subnets[0].cidr).unwrap()
            );
            let dns_source_route = checked(
                "ip",
                &[
                    "-4",
                    "-n",
                    &router,
                    "route",
                    "show",
                    "to",
                    &endpoint.address.to_string(),
                ],
            )
            .unwrap();
            assert!(String::from_utf8_lossy(&dns_source_route.stdout).contains("src 192.0.2.53"));
            assert!(link_exists(Some(&router), &rif));
            assert!(link_exists(None, &peer));
            assert!(!ns_exists(&endpoint_name(&endpoint)));
            let host_addresses = checked("ip", &["-j", "addr", "show", "dev", &peer]).unwrap();
            assert!(docker_link_addresses_match(&endpoint, &host_addresses.stdout, false).unwrap());
            assert!(writer.endpoints_ready(&endpoints).unwrap());
            assert!(writer.dns_state_ready(&config, &endpoints).unwrap());
            let subnet_gateway = checked(
                "ip",
                &["-j", "-4", "-n", &router, "addr", "show", "dev", "lo"],
            )
            .unwrap();
            assert!(
                String::from_utf8_lossy(&subnet_gateway.stdout).contains(&join.gateway.to_string())
            );
            let dns_address = checked(
                "ip",
                &["-j", "-4", "-n", &router, "addr", "show", "dev", "lo"],
            )
            .unwrap();
            assert!(
                String::from_utf8_lossy(&dns_address.stdout)
                    .contains(&vnet_core::DOCKER_DNS_IPV4.to_string())
            );
            assert!(
                writer
                    .endpoint_addresses_ready(&config, &endpoints)
                    .unwrap()
            );
            assert!(writer.endpoint_routes_ready(&endpoints).unwrap());
            drop(writer);
            let anti_spoof = firewall_script(&config, &endpoints, None, &[]).unwrap();
            assert!(anti_spoof.contains(&format!(
                "iifname {} ip saddr != {}",
                nft_quote(&rif),
                endpoint.address
            )));

            let holding_name = format!("docker-hold-{}", std::process::id());
            checked("ip", &["netns", "add", &holding_name]).unwrap();
            let holding = TestNamespace(holding_name);
            checked("ip", &["link", "set", &peer, "netns", &holding.0]).unwrap();
            checked(
                "ip",
                &["-n", &holding.0, "link", "set", &peer, "name", "eth0"],
            )
            .unwrap();

            let writer = NetworkWriter::acquire(&network).unwrap();
            assert!(writer.endpoints_ready(&endpoints).unwrap());
            assert!(writer.docker_join_info(&endpoint).is_err());
            drop(writer);

            reconcile(&config, &endpoints).unwrap();
            assert!(link_exists(Some(&router), &rif));
            remove_endpoint(&endpoint).unwrap();
            assert!(!link_exists(Some(&router), &rif));
            assert!(!link_exists(Some(&holding.0), "eth0"));
            remove_network(&network, &[]).unwrap();
            assert_eq!(forwarding(None), host_forwarding);
            assert_eq!(
                checked("nft", &["-s", "list", "ruleset"]).unwrap().stdout,
                host_firewall,
                "Docker dataplane must not change host nftables"
            );
        }

        #[test]
        fn endpoint_health_requires_mutually_linked_veth_indexes() {
            let router: Vec<LinkInfo> = serde_json::from_str(
                r#"[{"ifname":"r123","ifindex":4,"iflink":5,"flags":["UP"]}]"#,
            )
            .unwrap();
            let endpoint: Vec<LinkInfo> = serde_json::from_str(
                r#"[{"ifname":"eth0","ifindex":5,"iflink":4,"flags":["UP"]}]"#,
            )
            .unwrap();
            assert!(paired_endpoint_links(&router, &endpoint, "r123"));

            let endpoint_link_index: Vec<LinkInfo> = serde_json::from_str(
                r#"[{"ifname":"eth0","ifindex":5,"link_index":4,"flags":["UP"]}]"#,
            )
            .unwrap();
            assert!(paired_endpoint_links(&router, &endpoint_link_index, "r123"));

            let unrelated: Vec<LinkInfo> = serde_json::from_str(
                r#"[{"ifname":"eth0","ifindex":5,"iflink":8,"flags":["UP"]}]"#,
            )
            .unwrap();
            assert!(!paired_endpoint_links(&router, &unrelated, "r123"));
            assert!(!paired_endpoint_links(&router, &endpoint, "r456"));

            let down: Vec<LinkInfo> =
                serde_json::from_str(r#"[{"ifname":"eth0","ifindex":5,"iflink":4,"flags":[]}]"#)
                    .unwrap();
            assert!(!paired_endpoint_links(&router, &down, "r123"));
        }

        #[test]
        fn veth_ownership_requires_kind_and_all_mutual_kernel_indexes() {
            let first: LinkInfo = serde_json::from_str(
                r#"{"ifname":"h123","ifindex":4,"iflink":5,"linkinfo":{"info_kind":"veth"}}"#,
            )
            .unwrap();
            let second: LinkInfo = serde_json::from_str(
                r#"{"ifname":"p123","ifindex":5,"iflink":4,"linkinfo":{"info_kind":"veth"}}"#,
            )
            .unwrap();
            assert!(link_infos_are_veth_peers(&first, &second));

            let missing_indexes: LinkInfo =
                serde_json::from_str(r#"{"ifname":"p123","linkinfo":{"info_kind":"veth"}}"#)
                    .unwrap();
            assert!(!link_infos_are_veth_peers(
                &missing_indexes,
                &missing_indexes
            ));

            let not_a_veth: LinkInfo = serde_json::from_str(
                r#"{"ifname":"p123","ifindex":5,"iflink":4,"linkinfo":{"info_kind":"dummy"}}"#,
            )
            .unwrap();
            assert!(!link_infos_are_veth_peers(&first, &not_a_veth));
        }

        #[test]
        fn endpoint_address_health_requires_workload_and_transit_addresses() {
            let (_, endpoint) = fixture("address-health".into());
            let (_, transit, transit_prefix) = transit_pair(&endpoint).unwrap();
            let prefix = if endpoint.address.is_ipv4() { 32 } else { 128 };
            let expected = format!(
                r#"[{{"ifname":"eth0","addr_info":[{{"local":"{}","prefixlen":{prefix}}},{{"local":"{}","prefixlen":{transit_prefix}}}]}}]"#,
                endpoint.address, transit
            );
            assert!(endpoint_addresses_match(&endpoint, expected.as_bytes()).unwrap());
            assert!(
                !endpoint_addresses_match(&endpoint, br#"[{"ifname":"eth0","addr_info":[]}]"#)
                    .unwrap()
            );
        }

        #[test]
        fn endpoint_policy_fingerprint_requires_enabled_forwarding_and_table() {
            let first =
                policy_fingerprint(b"1\n1\n", b"table inet vnet { rule accept }\n").unwrap();
            let changed =
                policy_fingerprint(b"1\n1\n", b"table inet vnet { rule drop }\n").unwrap();
            assert_ne!(first, changed);
            assert!(policy_fingerprint(b"1\n0\n", b"table inet vnet { rule accept }\n").is_none());
            assert!(policy_fingerprint(b"1\n1\n", b"").is_none());
        }

        #[test]
        fn resolver_file_health_requires_exact_regular_file_contents() {
            use std::os::unix::fs::symlink;

            let root =
                std::env::temp_dir().join(format!("vnet-resolver-health-{}", std::process::id()));
            let path = root.join("resolv.conf");
            let target = root.join("target.conf");
            let expected = "nameserver 169.254.0.1\noptions attempts:1 timeout:1\n";
            fs::create_dir_all(&root).unwrap();
            assert!(!resolver_file_matches(&path, expected));

            fs::write(&path, expected).unwrap();
            assert!(resolver_file_matches(&path, expected));
            fs::write(&path, "nameserver 127.0.0.1\n").unwrap();
            assert!(!resolver_file_matches(&path, expected));
            fs::write(&target, expected).unwrap();
            fs::remove_file(&path).unwrap();
            symlink(&target, &path).unwrap();
            assert!(!resolver_file_matches(&path, expected));
            fs::remove_dir_all(root).unwrap();
        }

        #[test]
        fn policy_counter_parser_aggregates_established_flow_rules() {
            let output = br#"{"nftables":[
                {"rule":{"family":"inet","table":"vnet","chain":"forward","comment":"policy:web","expr":[{"counter":{"packets":3,"bytes":300}},{"accept":null}]}},
                {"rule":{"family":"inet","table":"vnet","chain":"forward","comment":"policy:web:reply","expr":[{"counter":{"packets":5,"bytes":500}},{"accept":null}]}},
                {"rule":{"family":"inet","table":"vnet","chain":"forward","comment":"policy:blocked","expr":[{"counter":{"packets":2,"bytes":200}},{"drop":null}]}}
            ]}"#;

            assert_eq!(
                parse_policy_counters(output).unwrap(),
                vec![
                    PolicyCounter {
                        policy: "blocked".into(),
                        packets: 2,
                        bytes: 200,
                    },
                    PolicyCounter {
                        policy: "web".into(),
                        packets: 8,
                        bytes: 800,
                    },
                ]
            );
        }

        #[test]
        fn firewall_policy_verdicts_include_counters() {
            let (mut config, _) = fixture("counter-test".into());
            config.policies = vec![
                PolicySpec {
                    name: "web".into(),
                    source: "workload".into(),
                    destination: "workload".into(),
                    source_endpoint_id: None,
                    destination_endpoint_id: None,
                    protocol: Protocol::Tcp,
                    ports: vec![443],
                    action: PolicyAction::Allow,
                },
                PolicySpec {
                    name: "blocked".into(),
                    source: "workload".into(),
                    destination: "workload".into(),
                    source_endpoint_id: None,
                    destination_endpoint_id: None,
                    protocol: Protocol::Any,
                    ports: vec![],
                    action: PolicyAction::Deny,
                },
                PolicySpec {
                    name: "blocked-web".into(),
                    source: "workload".into(),
                    destination: "workload".into(),
                    source_endpoint_id: None,
                    destination_endpoint_id: None,
                    protocol: Protocol::Tcp,
                    ports: vec![443],
                    action: PolicyAction::Deny,
                },
            ];
            let script = firewall_script(&config, &[], None, &[]).unwrap();
            assert!(script.contains("iifname \"lo\" accept comment \"vnet router loopback\""));
            assert!(script.contains(
                "ct state established,related accept comment \"vnet router initiated replies\""
            ));
            assert!(script.contains("counter accept comment \"policy:web\""));
            assert!(script.contains("counter accept comment \"policy:web:established\""));
            assert!(script.contains("counter accept comment \"policy:web:reply\""));
            assert!(script.contains("counter accept comment \"policy:web:related\""));
            assert!(script.contains(
                "ct state new ip saddr 10.211.1.0/24 ip daddr 10.211.1.0/24 tcp dport { 443 }"
            ));
            assert!(script.contains("ct state established ct direction original ct original ip saddr 10.211.1.0/24 ct original ip daddr 10.211.1.0/24 ct original protocol tcp tcp dport { 443 }"));
            assert!(script.contains("ct state established ct direction reply ct original ip saddr 10.211.1.0/24 ct original ip daddr 10.211.1.0/24 ct original protocol tcp tcp sport { 443 }"));
            assert!(!script.contains("ct original proto-dst"));
            assert!(script.contains("counter drop comment \"policy:blocked\""));
            assert!(script.contains("ct state established ct direction reply ct original ip saddr 10.211.1.0/24 ct original ip daddr 10.211.1.0/24 counter drop comment \"policy:blocked:reply-deny\""));
            assert!(script.contains("ct state established ct direction reply ct original ip saddr 10.211.1.0/24 ct original ip daddr 10.211.1.0/24 ct original protocol tcp tcp sport { 443 } counter drop comment \"policy:blocked-web:reply-deny\""), "{script}");
        }

        #[test]
        fn endpoint_policy_rules_match_current_selected_addresses() {
            let (mut config, mut source) = fixture("endpoint-policy-test".into());
            source.id = "0123456789abcdef0123456789abcdef".into();
            let mut destination = source.clone();
            destination.id = "fedcba9876543210fedcba9876543210".into();
            destination.name = "database".into();
            destination.address = "10.211.1.3".parse().unwrap();
            config.policies = vec![PolicySpec {
                name: "selected-endpoints".into(),
                source: "workload".into(),
                destination: "workload".into(),
                source_endpoint_id: Some(source.id.clone()),
                destination_endpoint_id: Some(destination.id.clone()),
                protocol: Protocol::Tcp,
                ports: vec![443],
                action: PolicyAction::Allow,
            }];

            let script =
                firewall_script(&config, &[source.clone(), destination.clone()], None, &[])
                    .unwrap();
            assert!(script.contains("ip saddr 10.211.1.2 ip daddr 10.211.1.3 tcp dport { 443 }"));
            assert!(
                script.contains("ct original ip saddr 10.211.1.2 ct original ip daddr 10.211.1.3")
            );

            destination.address = "10.211.1.4".parse().unwrap();
            let moved = firewall_script(&config, &[source, destination], None, &[]).unwrap();
            assert!(moved.contains("ip saddr 10.211.1.2 ip daddr 10.211.1.4 tcp dport { 443 }"));
            assert!(!moved.contains("ip saddr 10.211.1.2 ip daddr 10.211.1.3 tcp"));
        }

        #[test]
        fn decision_capture_is_opt_in_and_uses_stable_opaque_tags() {
            let (mut config, _) = fixture("decision-audit".into());
            config.policies = vec![PolicySpec {
                name: "human-readable-policy-name".into(),
                source: "workload".into(),
                destination: "workload".into(),
                source_endpoint_id: None,
                destination_endpoint_id: None,
                protocol: Protocol::Tcp,
                ports: vec![443],
                action: PolicyAction::Allow,
            }];

            let disabled = firewall_script(&config, &[], None, &[]).unwrap();
            assert!(!disabled.contains(" log group "));
            assert!(!disabled.contains("vnet default deny"));

            let enabled = firewall_script_with_decision_capture(
                &config,
                &[],
                &[],
                None,
                &[],
                Some(PolicyDecisionCapture {
                    group: 42,
                    generation: 19,
                }),
            )
            .unwrap();
            assert!(enabled.contains("ct state new ip saddr 10.211.1.0/24 ip daddr 10.211.1.0/24 tcp dport { 443 } log group 42 prefix \"v1:19:"));
            assert!(enabled.contains(" snaplen 0 queue-threshold 1"));
            assert!(enabled.contains("ct state new log group 42 prefix \"v1:19:00000000000000000000000000000000:deny\" snaplen 0 queue-threshold 1"));
            assert!(!enabled.contains("vnet default deny"));
            assert!(enabled.contains("hook forward priority filter; policy drop;"));
            assert!(
                enabled
                    .lines()
                    .filter(|line| line.contains(" log group "))
                    .all(|line| !line.contains("human-readable-policy-name"))
            );

            config.policies[0].name = "renamed-policy".into();
            let renamed = firewall_script_with_decision_capture(
                &config,
                &[],
                &[],
                None,
                &[],
                Some(PolicyDecisionCapture {
                    group: 42,
                    generation: 19,
                }),
            )
            .unwrap();
            let tag = |script: &str| {
                script
                    .lines()
                    .find(|line| line.contains("log group 42") && line.contains(":allow\""))
                    .unwrap()
                    .to_owned()
            };
            assert_eq!(tag(&enabled), tag(&renamed));
        }

        #[test]
        fn decision_capture_samples_explicit_reply_denies_before_dropping() {
            let (mut config, _) = fixture("reply-deny-audit".into());
            config.policies = vec![PolicySpec {
                name: "blocked-service".into(),
                source: "workload".into(),
                destination: "workload".into(),
                source_endpoint_id: None,
                destination_endpoint_id: None,
                protocol: Protocol::Tcp,
                ports: vec![443],
                action: PolicyAction::Deny,
            }];
            let script = firewall_script_with_decision_capture(
                &config,
                &[],
                &[],
                None,
                &[],
                Some(PolicyDecisionCapture {
                    group: 42,
                    generation: 19,
                }),
            )
            .unwrap();
            let base = "ct state established ct direction reply ct original ip saddr 10.211.1.0/24 ct original ip daddr 10.211.1.0/24 ct original protocol tcp tcp sport { 443 }";
            let log_at = script
                .find(&format!(
                    "{base} limit rate 10/second burst 50 packets log group 42 prefix \"v1:19:"
                ))
                .expect("reply-deny NFLOG rule");
            let drop_at = script
                .find(&format!(
                    "{base} counter drop comment \"policy:blocked-service:reply-deny\""
                ))
                .expect("reply-deny verdict");
            assert!(log_at < drop_at, "NFLOG must run before the deny");
            assert!(script[log_at..drop_at].contains(":reply_denied\" snaplen 0"));
        }

        #[test]
        #[ignore = "requires root, iproute2, conntrack and nftables with NFLOG"]
        fn decision_capture_edits_preserve_live_enforcement() {
            for ipv6 in [false, true] {
                let network = format!("observers-{}-{ipv6}", std::process::id());
                let (mut config, mut endpoint) = fixture(network.clone());
                if ipv6 {
                    config.network.cidr = "fd00:211::/32".parse().unwrap();
                    config.subnets[0].cidr = "fd00:211:1::/64".parse().unwrap();
                    endpoint.address = "fd00:211:1::2".parse().unwrap();
                }
                for (name, action, ports) in [
                    ("deny", PolicyAction::Deny, vec![443]),
                    ("allow", PolicyAction::Allow, vec![80, 8080]),
                ] {
                    config.policies.push(PolicySpec {
                        name: name.into(),
                        source: "workload".into(),
                        destination: "workload".into(),
                        source_endpoint_id: None,
                        destination_endpoint_id: None,
                        protocol: Protocol::Tcp,
                        ports,
                        action,
                    });
                }
                endpoint.id = "0123456789abcdef0123456789abcdef".into();
                let mut second = endpoint.clone();
                second.name = "second".into();
                second.id = "1123456789abcdef0123456789abcdef".into();
                second.address = if ipv6 { "fd00:211:1::3" } else { "10.211.1.3" }
                    .parse()
                    .unwrap();
                let endpoints = &[endpoint, second];
                let writer = NetworkWriter::acquire(&network).unwrap();
                let router = router_namespace_name(&network);
                writer.clear_decision_capture().unwrap();
                assert!(!ns_exists(&router));
                ensure_namespace(&router).unwrap();
                let _cleanup = TestNamespace(router.clone());
                writer.clear_decision_capture().unwrap();
                let baseline = firewall_script(&config, endpoints, None, &[])
                    .unwrap()
                    .replace("counter accept", "counter packets 9 bytes 900 accept");
                checked_stdin(
                    "ip",
                    &["netns", "exec", &router, "nft", "-f", "-"],
                    &baseline,
                )
                .unwrap();
                set_forwarding(&router, true).unwrap();
                checked(
                    "ip",
                    &[
                        "netns",
                        "exec",
                        &router,
                        "conntrack",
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
                    ],
                )
                .unwrap();
                let _workloads: Vec<_> = endpoints
                    .iter()
                    .map(|endpoint| {
                        let ns = endpoint_name(endpoint);
                        ensure_namespace(&ns).unwrap();
                        let cleanup = TestNamespace(ns);
                        ensure_link(endpoint, &router, config.network.cidr).unwrap();
                        cleanup
                    })
                    .collect();
                // The destination has no TCP listeners. A forwarded SYN gets
                // ECONNREFUSED, while the explicitly dropped SYN times out.
                let probe = || {
                    checked(
                        "ip",
                        &[
                            "netns",
                            "exec",
                            &endpoint_name(&endpoints[0]),
                            "python3",
                            "-c",
                            r#"
import errno, socket, sys
address = sys.argv[1]
for port in (80, 443):
    with socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET) as sock:
        sock.settimeout(6 if port == 80 else 0.5)
        try:
            sock.connect((address, port))
        except TimeoutError:
            assert port == 443
        except ConnectionRefusedError as error:
            assert port == 80 and error.errno == errno.ECONNREFUSED
        else:
            raise AssertionError('unexpected listener')
"#,
                            &endpoints[1].address.to_string(),
                        ],
                    )
                    .unwrap();
                };
                probe();
                let fingerprint = writer.enforcement_fingerprint(&config).unwrap();
                let identity = writer
                    .existing_decision_capture_namespace_identity()
                    .unwrap()
                    .unwrap();
                let expected = (fingerprint.as_str(), identity);
                let original = capture::inventory(&router).unwrap();
                let mut counters = writer.policy_counters().unwrap();
                assert!(counters.iter().any(|c| c.packets >= 9));
                let mut verify = || {
                    let mut rows = capture::inventory(&router).unwrap();
                    rows.retain(|row| capture::observer(&row["rule"]).is_none());
                    assert_eq!(rows, original, "enforcement handles changed");
                    assert_eq!(
                        writer.enforcement_fingerprint(&config).unwrap(),
                        fingerprint
                    );
                    assert_eq!(writer.policy_counters().unwrap(), counters);
                    let flows = checked(
                        "ip",
                        &["netns", "exec", &router, "conntrack", "-L", "-p", "udp"],
                    )
                    .unwrap();
                    assert!(String::from_utf8_lossy(&flows.stdout).contains("sport=4080"));
                    probe();
                    counters = writer.policy_counters().unwrap();
                };
                let first = DecisionCaptureConfig {
                    group: 7,
                    generation: 3,
                };
                let next = DecisionCaptureConfig {
                    group: 8,
                    generation: 4,
                };
                let matches = |settings| {
                    writer
                        .decision_capture_matches(
                            &config,
                            endpoints,
                            endpoints,
                            &[],
                            settings,
                            expected,
                        )
                        .unwrap()
                };
                let install = |settings| {
                    writer
                        .update_decision_capture(
                            &config,
                            endpoints,
                            endpoints,
                            &[],
                            Some(settings),
                            expected,
                        )
                        .unwrap()
                };
                assert!(!matches(first));
                assert!(
                    writer
                        .update_decision_capture(
                            &config,
                            endpoints,
                            endpoints,
                            &[],
                            Some(first),
                            (&fingerprint, (0, 0))
                        )
                        .is_err()
                );
                assert_eq!(capture::inventory(&router).unwrap(), original);
                install(first);
                assert!(matches(first));
                verify();
                let installed = capture::inventory(&router).unwrap();
                assert_eq!(
                    installed
                        .iter()
                        .filter_map(|row| capture::observer(&row["rule"]))
                        .count(),
                    // Two ingress, two groups of five, reply deny and terminal.
                    14
                );
                install(first);
                assert_eq!(capture::inventory(&router).unwrap(), installed);
                // Reject a stale anchor after the delete operations have
                // already been queued. nft must roll back the whole batch.
                let mut batch: serde_json::Value = serde_json::from_str(
                    &capture::changes(&config, endpoints, endpoints, &[], Some(next), &fingerprint)
                        .unwrap(),
                )
                .unwrap();
                let insert = batch["nftables"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|cmd| cmd.get("insert").is_some())
                    .unwrap();
                insert["insert"]["rule"]["handle"] = serde_json::json!(999999);
                assert!(capture::apply(&network, &batch.to_string()).is_err());
                assert_eq!(capture::inventory(&router).unwrap(), installed);
                verify();
                for chain in ["ingress", "forward"] {
                    let rows = capture::inventory(&router).unwrap();
                    let observer = rows
                        .iter()
                        .map(|row| &row["rule"])
                        .find(|rule| rule["chain"] == chain && capture::observer(rule).is_some())
                        .unwrap();
                    checked(
                        "ip",
                        &[
                            "netns",
                            "exec",
                            &router,
                            "nft",
                            "delete",
                            "rule",
                            "inet",
                            "vnet",
                            chain,
                            "handle",
                            &observer["handle"].to_string(),
                        ],
                    )
                    .unwrap();
                    assert!(!matches(first));
                    install(first);
                    assert!(matches(first));
                    verify();
                }
                install(next);
                assert!(matches(next));
                assert!(!matches(first));
                verify();
                writer.clear_decision_capture().unwrap();
                assert_eq!(capture::inventory(&router).unwrap(), original);
                verify();
                let drifted = baseline.replace("dport { 443 }", "dport { 444 }");
                assert_ne!(baseline, drifted);
                checked_stdin(
                    "ip",
                    &["netns", "exec", &router, "nft", "-f", "-"],
                    &drifted,
                )
                .unwrap();
                let changed = capture::inventory(&router).unwrap();
                assert!(
                    writer
                        .update_decision_capture(
                            &config,
                            endpoints,
                            endpoints,
                            &[],
                            Some(next),
                            expected
                        )
                        .is_err()
                );
                assert_eq!(capture::inventory(&router).unwrap(), changed);
            }
        }

        #[test]
        fn decision_capture_logs_endpoint_anti_spoof_drops_before_the_drop() {
            let (config, mut endpoint) = fixture("decision-anti-spoof".into());
            endpoint.id = "0123456789abcdef0123456789abcdef".into();
            let script = firewall_script_with_decision_capture(
                &config,
                std::slice::from_ref(&endpoint),
                std::slice::from_ref(&endpoint),
                None,
                &[],
                Some(PolicyDecisionCapture {
                    group: 42,
                    generation: 19,
                }),
            )
            .unwrap();
            let log = script
                .lines()
                .position(|line| {
                    line.contains("prefix \"v2:19:00000000000000000000000000000000:anti_spoof:0123456789abcdef0123456789abcdef\"")
                })
                .expect("anti-spoof log rule is present");
            let drop = script
                .lines()
                .position(|line| line.contains("comment \"vnet anti-spoof\""))
                .expect("anti-spoof drop rule is present");
            assert!(
                script
                    .lines()
                    .nth(log)
                    .unwrap()
                    .starts_with("add rule inet vnet ingress ")
            );
            assert!(
                log < drop,
                "NFLOG observation must precede the unchanged drop"
            );
        }

        #[test]
        fn decision_capture_logs_ipv6_endpoint_anti_spoof_drops() {
            let (config, mut endpoint) = fixture("decision-anti-spoof-v6".into());
            endpoint.id = "0123456789abcdef0123456789abcdef".into();
            endpoint.address = "fd00:211:1::2".parse().unwrap();
            let script = firewall_script_with_decision_capture(
                &config,
                std::slice::from_ref(&endpoint),
                std::slice::from_ref(&endpoint),
                None,
                &[],
                Some(PolicyDecisionCapture {
                    group: 42,
                    generation: 20,
                }),
            )
            .unwrap();
            let (_, transit, _) = transit_pair(&endpoint).unwrap();
            assert!(script.contains(&format!(
                "ip6 saddr != {} ip6 saddr != {transit} ip6 saddr != fe80::/10 ip6 saddr != :: log group 42 prefix \"v2:20:00000000000000000000000000000000:anti_spoof:0123456789abcdef0123456789abcdef\" snaplen 0 queue-threshold 1",
                endpoint.address
            )));
        }

        #[test]
        fn anti_spoof_capture_uses_replacement_incarnation_and_opaque_ids_only() {
            let (config, mut endpoint) = fixture("decision-replacement".into());
            let capture = Some(PolicyDecisionCapture {
                group: 16,
                generation: 21,
            });
            endpoint.id = "0123456789abcdef0123456789abcdef".into();
            let original = firewall_script_with_decision_capture(
                &config,
                std::slice::from_ref(&endpoint),
                &[],
                None,
                &[],
                capture,
            )
            .unwrap();
            endpoint.id = "fedcba9876543210fedcba9876543210".into();
            let replacement = firewall_script_with_decision_capture(
                &config,
                std::slice::from_ref(&endpoint),
                &[],
                None,
                &[],
                capture,
            )
            .unwrap();
            assert!(original.contains(":anti_spoof:0123456789abcdef0123456789abcdef"));
            assert!(replacement.contains(":anti_spoof:fedcba9876543210fedcba9876543210"));
            assert!(!replacement.contains("0123456789abcdef0123456789abcdef"));
            endpoint.id = "unsafe:endpoint-name".into();
            let legacy = firewall_script_with_decision_capture(
                &config,
                std::slice::from_ref(&endpoint),
                &[],
                None,
                &[],
                capture,
            )
            .unwrap();
            assert!(legacy.contains("v1:21:00000000000000000000000000000000:anti_spoof\""));
            assert!(!legacy.contains("unsafe:endpoint-name"));
        }

        fn capture_overflow_fixture() -> (NetworkConfig, Vec<Endpoint>) {
            let (mut config, template) = fixture(format!("cap-limit-{}", std::process::id()));
            config.network.cidr = "fd00:211::/48".parse().unwrap();
            config.subnets[0].cidr = "fd00:211:0:1::/64".parse().unwrap();
            config.subnets.push(SubnetSpec {
                name: "other".into(),
                cidr: "fd00:211:0:2::/64".parse().unwrap(),
            });
            let endpoints = (1..=4095)
                .map(|i| {
                    let subnet = if i == 1 { 0 } else { 1 };
                    Endpoint {
                        id: format!("{i:032x}"),
                        name: format!("workload-{i}"),
                        subnet: config.subnets[subnet].name.clone(),
                        address: format!("fd00:211:0:{}::{i:x}", subnet + 1).parse().unwrap(),
                        ..template.clone()
                    }
                })
                .collect();
            config.policies = vec![PolicySpec {
                name: "local".into(),
                source: "workload".into(),
                destination: "other".into(),
                source_endpoint_id: None,
                destination_endpoint_id: None,
                protocol: Protocol::Any,
                ports: vec![],
                action: PolicyAction::Allow,
            }];
            (config, endpoints)
        }

        #[test]
        fn baseline_limit_applies_with_and_without_subnet_observers() {
            let (mut config, endpoints) = capture_overflow_fixture();
            let settings = Some(DecisionCaptureConfig {
                group: 7,
                generation: 3,
            });
            for selector in [None, Some(endpoints[0].id.clone())] {
                config.policies[0].source_endpoint_id = selector;
                // One policy observer plus the terminal observer. The final
                // ingress changes the baseline from exactly 4096 to 4097.
                let at_limit = &endpoints[..4094];
                let script = firewall_script_with_decision_capture(
                    &config,
                    at_limit,
                    at_limit,
                    None,
                    &[],
                    settings,
                )
                .unwrap();
                assert_eq!(
                    script
                        .lines()
                        .filter(|l| l.ends_with(" snaplen 0 queue-threshold 1"))
                        .count(),
                    4096
                );
                assert!(matches!(
                    firewall_script_with_decision_capture(
                        &config,
                        &endpoints,
                        &endpoints,
                        None,
                        &[],
                        settings
                    ),
                    Err(DataplaneError::CaptureObserverLimit {
                        required: 4097,
                        limit: 4096
                    })
                ));
                let plain = firewall_script(&config, &endpoints, None, &[]).unwrap();
                assert!(plain.contains("counter accept comment \"policy:local\""));
                assert!(!plain.contains("log group"));
            }
        }

        #[test]
        #[ignore = "requires root, iproute2 and nftables with NFLOG"]
        fn capture_overflow_preserves_applied_enforcement_and_clears_stale_logs() {
            let (config, endpoints) = capture_overflow_fixture();
            let writer = NetworkWriter::acquire(&config.network.name).unwrap();
            let router = router_namespace_name(&config.network.name);
            ensure_namespace(&router).unwrap();
            let _cleanup = TestNamespace(router.clone());
            let settings = DecisionCaptureConfig {
                group: 7,
                generation: 3,
            };
            firewall(
                &config,
                &endpoints,
                &endpoints,
                &router,
                None,
                &[],
                Some(settings),
            )
            .unwrap();
            set_forwarding(&router, true).unwrap();
            let original = capture::inventory(&router).unwrap();
            assert!(
                original
                    .iter()
                    .all(|row| capture::observer(&row["rule"]).is_none())
            );
            assert!(
                original
                    .iter()
                    .any(|row| row["rule"]["comment"] == "policy:local")
            );
            let fingerprint = writer.enforcement_fingerprint(&config).unwrap();
            let namespace = writer
                .existing_decision_capture_namespace_identity()
                .unwrap()
                .unwrap();
            let old = DecisionCaptureConfig {
                generation: 2,
                ..settings
            }
            .log_rule(
                "forward",
                "ct state new",
                "00000000000000000000000000000000",
                "deny",
            );
            checked_stdin(
                "ip",
                &["netns", "exec", &router, "nft", "-f", "-"],
                &format!("{old}\n"),
            )
            .unwrap();
            assert!(matches!(
                writer.update_decision_capture(
                    &config,
                    &endpoints,
                    &endpoints,
                    &[],
                    Some(settings),
                    (&fingerprint, namespace)
                ),
                Err(DataplaneError::CaptureObserverLimit {
                    required: 4097,
                    limit: 4096
                })
            ));
            assert_eq!(capture::inventory(&router).unwrap(), original);
            assert_eq!(
                writer.enforcement_fingerprint(&config).unwrap(),
                fingerprint
            );
        }

        #[test]
        fn subnet_flow_budgets_reserve_all_baseline_observers() {
            let (mut config, template) = fixture("source-limits".into());
            let endpoints: Vec<_> = (1..=65)
                .map(|i| Endpoint {
                    id: format!("{i:032x}"),
                    name: format!("worker-{i}"),
                    address: format!("10.211.1.{i}").parse().unwrap(),
                    ..template.clone()
                })
                .collect();
            // 64 ingress + 63 allow + terminal leaves room for exactly 31
            // expansions of 128 additional observers, totalling 4096.
            config.policies = (1..=63)
                .map(|port| PolicySpec {
                    name: format!("allow-{port}"),
                    source: "workload".into(),
                    destination: "workload".into(),
                    source_endpoint_id: None,
                    destination_endpoint_id: None,
                    protocol: Protocol::Tcp,
                    ports: vec![port],
                    action: PolicyAction::Allow,
                })
                .collect();
            let generate = |endpoints: &[Endpoint]| {
                firewall_script_with_decision_capture(
                    &config,
                    endpoints,
                    endpoints,
                    None,
                    &[],
                    Some(PolicyDecisionCapture {
                        group: 7,
                        generation: 3,
                    }),
                )
                .unwrap()
            };
            let full = generate(&endpoints[..64]);
            assert_eq!(
                full.lines().filter(|l| l.contains("log group")).count(),
                4096
            );
            assert_eq!(
                full.lines().filter(|l| l.contains(":allow:")).count(),
                31 * 64
            );
            let unknown = generate(&endpoints);
            assert_eq!(
                unknown.lines().filter(|l| l.contains("log group")).count(),
                65 + 63 + 1
            );
            assert!(!unknown.contains(":allow:"));
            let mut reversed = endpoints[..64].to_vec();
            reversed.reverse();
            let forward = |script: &str| {
                script
                    .lines()
                    .filter(|l| l.starts_with("add rule inet vnet forward"))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            assert_eq!(forward(&generate(&reversed)), forward(&full));
        }

        #[test]
        fn subnet_flow_expands_for_local_ipv4_and_ipv6_only() {
            for (address, cidr, network, family) in [
                ("10.211.1.2", "10.211.1.0/24", "10.211.0.0/16", "ip"),
                (
                    "fd00:211:0:1::2",
                    "fd00:211:0:1::/64",
                    "fd00:211::/48",
                    "ip6",
                ),
            ] {
                let (mut config, mut endpoint) = fixture("local-flow".into());
                endpoint.id = "0123456789abcdef0123456789abcdef".into();
                config.network.cidr = network.parse().unwrap();
                config.subnets[0].cidr = cidr.parse().unwrap();
                endpoint.address = address.parse().unwrap();
                for action in [PolicyAction::Allow, PolicyAction::Deny] {
                    config.policies = vec![PolicySpec {
                        name: "local".into(),
                        source: "workload".into(),
                        destination: "workload".into(),
                        source_endpoint_id: None,
                        destination_endpoint_id: None,
                        protocol: Protocol::Any,
                        ports: vec![],
                        action,
                    }];
                    let inventory = std::slice::from_ref(&endpoint);
                    let script = firewall_script_with_decision_capture(
                        &config,
                        inventory,
                        inventory,
                        None,
                        &[],
                        Some(PolicyDecisionCapture {
                            group: 16,
                            generation: 31,
                        }),
                    )
                    .unwrap();
                    let logs: Vec<_> = script
                        .lines()
                        .filter(|l| {
                            l.starts_with("add rule inet vnet forward ct state new")
                                && l.contains("log group")
                                && l.contains(cidr)
                        })
                        .collect();
                    assert_eq!(logs.len(), 3);
                    let iface = nft_quote(&router_if(&endpoint));
                    assert!(
                        logs[0].contains(&format!("iifname {iface} {family} saddr {address} log"))
                    );
                    let mut replacement = endpoint.clone();
                    replacement.id = "fedcba9876543210fedcba9876543210".into();
                    let changed = std::slice::from_ref(&replacement);
                    let replacement_script = firewall_script_with_decision_capture(
                        &config,
                        changed,
                        changed,
                        None,
                        &[],
                        Some(PolicyDecisionCapture {
                            group: 16,
                            generation: 32,
                        }),
                    )
                    .unwrap();
                    assert!(
                        replacement_script.contains(
                            &logs[0]
                                .replace("v2:31:", "v2:32:")
                                .replace(&endpoint.id, &replacement.id)
                        )
                    );
                    assert!(!replacement_script.contains(&endpoint.id));
                    assert!(logs[0].contains(&format!(":{}\"", endpoint.id)));
                    assert!(
                        logs[1]
                            .contains(&format!("iifname {iface} {family} saddr != {address} log"))
                    );
                    assert!(logs[2].contains(&format!("iifname != {iface} log")));
                    assert!(
                        logs[1..]
                            .iter()
                            .all(|line| line.contains("prefix \"v1:31:"))
                    );
                }
            }
        }

        #[test]
        fn flow_capture_attributes_only_one_uniquely_resolved_endpoint_selector() {
            for ipv6 in [false, true] {
                let (mut config, mut source) = fixture("flow-attribution".into());
                source.id = "0123456789abcdef0123456789abcdef".into();
                let mut destination = source.clone();
                destination.id = "fedcba9876543210fedcba9876543210".into();
                destination.name = "destination".into();
                destination.address = "10.211.1.3".parse().unwrap();
                if ipv6 {
                    config.network.cidr = "fd00:211::/48".parse().unwrap();
                    config.subnets[0].cidr = "fd00:211:0:1::/64".parse().unwrap();
                    source.address = "fd00:211:0:1::2".parse().unwrap();
                    destination.address = "fd00:211:0:1::3".parse().unwrap();
                }
                let endpoints = [source.clone(), destination.clone()];
                for action in [PolicyAction::Allow, PolicyAction::Deny] {
                    for selected in [
                        "source",
                        "destination",
                        "both",
                        "neither",
                        "duplicate",
                        "missing",
                    ] {
                        let source_id =
                            matches!(selected, "source" | "both" | "duplicate" | "missing")
                                .then(|| source.id.clone());
                        let destination_id = matches!(selected, "destination" | "both")
                            .then(|| destination.id.clone());
                        config.policies = vec![PolicySpec {
                            name: "selected-flow".into(),
                            source: "workload".into(),
                            destination: "workload".into(),
                            source_endpoint_id: source_id,
                            destination_endpoint_id: destination_id,
                            protocol: Protocol::Tcp,
                            ports: vec![443],
                            action: action.clone(),
                        }];
                        let mut inventory = endpoints.to_vec();
                        if selected == "duplicate" {
                            inventory.push(source.clone());
                        }
                        if selected == "missing" {
                            inventory.retain(|endpoint| endpoint.id != source.id);
                        }
                        let script = firewall_script_with_decision_capture(
                            &config,
                            &[],
                            &inventory,
                            None,
                            &[],
                            Some(PolicyDecisionCapture {
                                group: 16,
                                generation: 31,
                            }),
                        )
                        .unwrap();
                        let logs = script
                            .lines()
                            .filter(|line| line.contains("log group") && line.contains("tcp"))
                            .collect::<Vec<_>>();
                        if selected == "missing" {
                            assert!(logs.is_empty());
                            continue;
                        }
                        assert!(!logs.is_empty());
                        for line in logs {
                            match selected {
                                "source" => {
                                    assert!(line.contains(&format!(":{}\"", source.id)), "{line}")
                                }
                                "destination" => assert!(
                                    line.contains(&format!(":{}\"", destination.id)),
                                    "{line}"
                                ),
                                _ => assert!(line.contains("prefix \"v1:31:"), "{line}"),
                            }
                        }
                    }
                }
            }
        }

        #[test]
        fn missing_selected_endpoint_emits_no_policy_permission() {
            let (mut config, source) = fixture("endpoint-policy-missing".into());
            config.policies = vec![PolicySpec {
                name: "missing-endpoint".into(),
                source: "workload".into(),
                destination: "workload".into(),
                source_endpoint_id: Some("0123456789abcdef0123456789abcdef".into()),
                destination_endpoint_id: None,
                protocol: Protocol::Tcp,
                ports: vec![443],
                action: PolicyAction::Allow,
            }];
            let script = firewall_script(&config, &[source], None, &[]).unwrap();
            assert!(!script.contains("policy:missing-endpoint"));
        }

        #[test]
        fn remote_policy_inventory_matches_endpoints_not_assigned_to_local_node() {
            let (mut config, mut source) = fixture("distributed-endpoint-policy".into());
            source.id = "0123456789abcdef0123456789abcdef".into();
            let mut remote_destination = source.clone();
            remote_destination.id = "fedcba9876543210fedcba9876543210".into();
            remote_destination.name = "remote-destination".into();
            remote_destination.address = "10.211.1.3".parse().unwrap();
            config.policies = vec![PolicySpec {
                name: "remote-endpoint-flow".into(),
                source: "workload".into(),
                destination: "workload".into(),
                source_endpoint_id: Some(source.id.clone()),
                destination_endpoint_id: Some(remote_destination.id.clone()),
                protocol: Protocol::Tcp,
                ports: vec![443],
                action: PolicyAction::Allow,
            }];

            let script = firewall_script_with_policy_endpoints(
                &config,
                std::slice::from_ref(&source),
                &[source.clone(), remote_destination],
                None,
                &[],
            )
            .unwrap();
            assert!(script.contains("ip saddr 10.211.1.2 ip daddr 10.211.1.3 tcp dport { 443 }"));
        }

        #[test]
        fn selected_endpoint_must_belong_to_its_configured_subnet() {
            let (mut config, mut source) = fixture("endpoint-policy-mismatch".into());
            config.subnets.push(SubnetSpec {
                name: "other".into(),
                cidr: "10.211.2.0/24".parse().unwrap(),
            });
            source.subnet = "other".into();
            source.address = "10.211.2.2".parse().unwrap();
            config.policies = vec![PolicySpec {
                name: "wrong-subnet-endpoint".into(),
                source: "workload".into(),
                destination: "workload".into(),
                source_endpoint_id: Some(source.id.clone()),
                destination_endpoint_id: None,
                protocol: Protocol::Any,
                ports: vec![],
                action: PolicyAction::Allow,
            }];
            assert!(firewall_script(&config, &[source], None, &[]).is_err());
        }

        #[test]
        fn remote_policy_endpoint_inventory_rejects_invalid_identity_and_scope() {
            let (config, mut valid) = fixture("policy-inventory-validation".into());
            valid.id = "0123456789abcdef0123456789abcdef".into();
            assert!(validate_policy_endpoints(&config, std::slice::from_ref(&valid)).is_ok());

            for invalid in [
                Endpoint {
                    id: "not-an-endpoint-id".into(),
                    ..valid.clone()
                },
                Endpoint {
                    network: "other-network".into(),
                    ..valid.clone()
                },
                Endpoint {
                    subnet: "missing".into(),
                    ..valid.clone()
                },
                Endpoint {
                    address: "10.212.1.2".parse().unwrap(),
                    ..valid.clone()
                },
            ] {
                assert!(
                    validate_policy_endpoints(&config, std::slice::from_ref(&invalid)).is_err(),
                    "accepted invalid policy endpoint {invalid:?}"
                );
            }
            let duplicate = Endpoint {
                id: "fedcba9876543210fedcba9876543210".into(),
                name: "second".into(),
                address: valid.address,
                ..valid.clone()
            };
            assert!(validate_policy_endpoints(&config, &[valid, duplicate]).is_err());
        }

        #[test]
        fn peering_requires_both_networks_to_allow_and_deny_wins() {
            let (mut local, source_endpoint) = fixture("peer-policy-test".into());
            local.network.name = "blue".into();
            local.network.cidr = "10.0.0.0/16".parse().unwrap();
            local.subnets[0].name = "frontend".into();
            local.subnets[0].cidr = "10.0.1.0/24".parse().unwrap();
            let allow = vnet_core::PeeringPolicySpec {
                name: "frontend-to-database".into(),
                source_network: "blue".into(),
                source_subnet: "frontend".into(),
                source_endpoint_id: None,
                destination_network: "green".into(),
                destination_subnet: "database".into(),
                destination_endpoint_id: None,
                protocol: Protocol::Tcp,
                ports: vec![5432],
                action: PolicyAction::Allow,
            };
            local.peering_policies = vec![allow.clone()];
            let peer_allow = allow.clone();
            let peer = vnet_core::PeeringNetworkSpec {
                network: "green".into(),
                subnets: vec![vnet_core::SubnetSpec {
                    name: "database".into(),
                    cidr: "10.2.1.0/24".parse().unwrap(),
                }],
                policies: vec![peer_allow],
                endpoints: vec![],
            };
            let script = firewall_script(&local, &[], None, std::slice::from_ref(&peer)).unwrap();
            assert!(script.contains(
                "tcp dport { 5432 } counter accept comment \"peering:green:frontend-to-database\""
            ));

            let mut no_peer_allow = peer.clone();
            no_peer_allow.policies.clear();
            let script = firewall_script(&local, &[], None, &[no_peer_allow]).unwrap();
            assert!(!script.contains("peering:green:frontend-to-database\""));

            let mut peer_deny = peer.clone();
            let mut deny = allow;
            deny.name = "database-deny".into();
            deny.action = PolicyAction::Deny;
            peer_deny.policies.push(deny);
            let script =
                firewall_script(&local, &[], None, std::slice::from_ref(&peer_deny)).unwrap();
            assert!(script.contains(
                "tcp dport { 5432 } counter drop comment \"peering:green:frontend-to-database\""
            ));
            assert!(script.contains("ct state established ct direction reply ct original ip saddr 10.0.1.0/24 ct original ip daddr 10.2.1.0/24 ct original protocol tcp tcp sport { 5432 } counter drop comment \"peering:green:frontend-to-database:reply-deny\""));
            assert!(!script.contains(
                "tcp dport { 5432 } counter accept comment \"peering:green:frontend-to-database\""
            ));
            let audited = firewall_script_with_decision_capture(
                &local,
                &[],
                &[],
                None,
                std::slice::from_ref(&peer_deny),
                Some(PolicyDecisionCapture {
                    group: 42,
                    generation: 19,
                }),
            )
            .unwrap();
            assert!(
                audited
                    .contains("limit rate 10/second burst 50 packets log group 42 prefix \"v1:19:")
            );
            assert!(audited.contains(":reply_denied\" snaplen 0 queue-threshold 1"));
            let mut any_deny = peer.clone();
            let mut deny_any = peer.policies[0].clone();
            deny_any.name = "deny-any-reply".into();
            deny_any.protocol = Protocol::Any;
            deny_any.ports.clear();
            deny_any.action = PolicyAction::Deny;
            any_deny.policies.push(deny_any);
            let script = firewall_script(&local, &[], None, &[any_deny]).unwrap();
            assert!(script.contains("ct state established ct direction reply ct original ip saddr 10.0.1.0/24 ct original ip daddr 10.2.1.0/24 counter drop comment \"peering:green:deny-any-reply:reply-deny\""));

            let mut selected_policy = peer.policies[0].clone();
            selected_policy.source_endpoint_id = Some("0123456789abcdef0123456789abcdef".into());
            selected_policy.destination_endpoint_id =
                Some("fedcba9876543210fedcba9876543210".into());
            local.peering_policies = vec![selected_policy.clone()];
            let mut selected_peer = peer.clone();
            selected_peer.policies = vec![selected_policy];
            selected_peer.endpoints = vec![vnet_core::PeeringEndpointSpec {
                id: "fedcba9876543210fedcba9876543210".into(),
                subnet: "database".into(),
                address: "10.2.1.9".parse().unwrap(),
            }];
            let mut local_endpoint = source_endpoint;
            local_endpoint.id = "0123456789abcdef0123456789abcdef".into();
            local_endpoint.network = "blue".into();
            local_endpoint.subnet = "frontend".into();
            local_endpoint.address = "10.0.1.9".parse().unwrap();
            let selected_script = firewall_script_with_policy_endpoints(
                &local,
                &[],
                &[local_endpoint.clone()],
                None,
                std::slice::from_ref(&selected_peer),
            )
            .unwrap();
            assert!(selected_script.contains(
                "ip saddr 10.0.1.0/24 ip daddr 10.2.1.0/24 ip saddr 10.0.1.9 ip daddr 10.2.1.9 tcp"
            ));
            assert!(
                selected_script
                    .contains("ct original ip saddr 10.0.1.9 ct original ip daddr 10.2.1.9")
            );
            for side in [
                "source",
                "destination",
                "both",
                "duplicate",
                "missing",
                "other-network-collision",
            ] {
                let mut scoped_local = local.clone();
                let mut scoped_peer = selected_peer.clone();
                let mut policy = scoped_peer.policies[0].clone();
                policy.action = PolicyAction::Allow;
                if side != "both" {
                    if side == "destination" {
                        policy.source_endpoint_id = None;
                    } else {
                        policy.destination_endpoint_id = None;
                    }
                }
                scoped_local.peering_policies = vec![policy.clone()];
                scoped_peer.policies = vec![policy];
                let mut inventory = vec![local_endpoint.clone()];
                if side == "duplicate" {
                    inventory.push(local_endpoint.clone());
                }
                if side == "missing" {
                    inventory.clear();
                }
                if side == "other-network-collision" {
                    scoped_peer.endpoints[0].id = local_endpoint.id.clone();
                }
                let audited = firewall_script_with_decision_capture(
                    &scoped_local,
                    &[],
                    &inventory,
                    None,
                    &[scoped_peer],
                    Some(PolicyDecisionCapture {
                        group: 16,
                        generation: 42,
                    }),
                )
                .unwrap();
                let logs = audited
                    .lines()
                    .filter(|line| line.contains("log group") && line.contains("tcp dport"))
                    .collect::<Vec<_>>();
                if side == "missing" {
                    assert!(logs.is_empty());
                    continue;
                }
                assert_eq!(logs.len(), 1);
                match side {
                    "source" | "other-network-collision" => {
                        assert!(logs[0].contains(&format!(":{}\"", local_endpoint.id)))
                    }
                    "destination" => {
                        assert!(logs[0].contains(":fedcba9876543210fedcba9876543210\""))
                    }
                    _ => assert!(logs[0].contains("prefix \"v1:42:")),
                }
            }
            let mut mismatched_peer = selected_peer.clone();
            mismatched_peer.policies[0].destination_endpoint_id =
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
            let mismatch_script = firewall_script_with_policy_endpoints(
                &local,
                &[],
                std::slice::from_ref(&local_endpoint),
                None,
                &[mismatched_peer],
            )
            .unwrap();
            assert!(!mismatch_script.contains("peering:green:frontend-to-database\""));
            selected_peer.endpoints.clear();
            let missing_script =
                firewall_script(&local, &[], None, std::slice::from_ref(&selected_peer)).unwrap();
            assert!(!missing_script.contains("peering:green:frontend-to-database\""));

            let (mut local_v6, mut source_v6) = fixture("peer-policy-v6-test".into());
            local_v6.network.name = "blue".into();
            local_v6.subnets[0].name = "frontend".into();
            local_v6.subnets[0].cidr = "fd00:1::/64".parse().unwrap();
            source_v6.id = "0123456789abcdef0123456789abcdef".into();
            source_v6.network = "blue".into();
            source_v6.subnet = "frontend".into();
            source_v6.address = "fd00:1::9".parse().unwrap();
            let mut v6_policy = selected_peer.policies[0].clone();
            v6_policy.source_endpoint_id = Some(source_v6.id.clone());
            v6_policy.destination_endpoint_id = Some("fedcba9876543210fedcba9876543210".into());
            local_v6.peering_policies = vec![v6_policy.clone()];
            let peer_v6 = vnet_core::PeeringNetworkSpec {
                network: "green".into(),
                subnets: vec![vnet_core::SubnetSpec {
                    name: "database".into(),
                    cidr: "fd00:2::/64".parse().unwrap(),
                }],
                policies: vec![v6_policy],
                endpoints: vec![vnet_core::PeeringEndpointSpec {
                    id: "fedcba9876543210fedcba9876543210".into(),
                    subnet: "database".into(),
                    address: "fd00:2::9".parse().unwrap(),
                }],
            };
            let v6_script = firewall_script_with_policy_endpoints(
                &local_v6,
                &[],
                &[source_v6],
                None,
                &[peer_v6],
            )
            .unwrap();
            assert!(v6_script.contains(
                "ip6 saddr fd00:1::/64 ip6 daddr fd00:2::/64 ip6 saddr fd00:1::9 ip6 daddr fd00:2::9 tcp"
            ));
            assert!(
                v6_script
                    .contains("ct original ip6 saddr fd00:1::9 ct original ip6 daddr fd00:2::9")
            );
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
                let setup_sysctl = if fault == "sysctl" || fault == "disable" || fault == "rollback"
                {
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
                let guard = if fault == "disable" || fault == "rollback" {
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
                if fault == "disable" || fault == "rollback" {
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
                } else if fault == "rollback" {
                    assert_eq!(router_after, "1\n0\n", "activation must be partial");
                    assert!(
                        error.contains("enabling router forwarding failed")
                            && error.contains("injected rollback"),
                        "{error}"
                    );
                    let rules = String::from_utf8(guard).unwrap();
                    assert!(
                        rules.contains("hook forward priority filter; policy drop;")
                            && !rules.contains(" accept"),
                        "activation and rollback failures must leave quarantine installed: {rules}"
                    );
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
                (
                    "rollback",
                    r#"#!/bin/sh
for arg do
    if [ "$arg" = 'net.ipv6.conf.all.forwarding=1' ]; then
        "$VNET_TEST_REAL_TOOL" -qw net.ipv4.ip_forward=1 || exit 2
        touch "$VNET_TEST_ROLLBACK_READY"
        echo injected activation >&2
        exit 1
    fi
    if [ "$arg" = 'net.ipv6.conf.all.forwarding=0' ] && [ -e "$VNET_TEST_ROLLBACK_READY" ]; then
        echo injected rollback >&2
        exit 1
    fi
done
exec "$VNET_TEST_REAL_TOOL" "$@"
"#,
                ),
            ] {
                let tool = if program == "disable" || program == "rollback" {
                    "sysctl"
                } else {
                    program
                };
                let shim = dir.join(tool);
                let rollback_ready = dir.join("rollback-ready");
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
                    .env("VNET_TEST_ROLLBACK_READY", &rollback_ready)
                    .env(CASE, program)
                    .status()
                    .unwrap();
                fs::remove_file(shim).unwrap();
                let _ = fs::remove_file(rollback_ready);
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
                forwarding: Vec::new(),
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
            assert!(
                rules.contains("iifname \"lo\" accept comment \"vnet router loopback\""),
                "{rules}"
            );
            assert!(
                rules.contains(
                    "ct state established,related accept comment \"vnet router initiated replies\""
                ),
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
            let holding = format!("recovery-hold-{}", std::process::id());

            reconcile(&config, std::slice::from_ref(&endpoint)).unwrap();
            checked("ip", &["netns", "add", &holding]).unwrap();
            let holding = TestNamespace(holding);
            checked(
                "ip",
                &["-n", &router, "link", "set", &rif, "netns", &holding.0],
            )
            .unwrap();
            assert!(!link_exists(Some(&router), &rif));
            assert!(link_exists(Some(&ens), "eth0"));

            let writer = NetworkWriter::acquire(&network).unwrap();
            assert!(
                !writer
                    .endpoints_ready(std::slice::from_ref(&endpoint))
                    .unwrap()
            );
            drop(writer);

            let recovery = reconcile(&config, std::slice::from_ref(&endpoint));
            let repaired = link_exists(Some(&router), &rif)
                && link_exists(Some(&ens), "eth0")
                && recovery.is_ok();
            drop(holding);
            remove_network(&network, std::slice::from_ref(&endpoint)).unwrap();
            assert!(
                repaired,
                "partial veth state was not repaired: {recovery:?}"
            );
        }

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn linux_backend_recovers_veth_ends_moved_before_rename_after_restart() {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            for (case, move_peer_to_endpoint) in [false, true].into_iter().enumerate() {
                let network = format!("staged-link-recovery-{nonce:x}-{case}");
                let (config, endpoint) = fixture(network.clone());
                let router = router_namespace_name(&network);
                let rif = router_if(&endpoint);
                let host = host_if(&endpoint);
                let peer = peer_if(&endpoint);
                let ens = endpoint_name(&endpoint);

                reconcile(&config, std::slice::from_ref(&endpoint)).unwrap();
                checked("ip", &["-n", &router, "link", "del", "dev", &rif]).unwrap();
                checked(
                    "ip",
                    &["link", "add", &host, "type", "veth", "peer", "name", &peer],
                )
                .unwrap();
                checked("ip", &["link", "set", &host, "netns", &router]).unwrap();
                if move_peer_to_endpoint {
                    checked("ip", &["link", "set", &peer, "netns", &ens]).unwrap();
                }

                let recovery = reconcile(&config, std::slice::from_ref(&endpoint));
                let staged_router = link_exists(Some(&router), &host);
                let staged_endpoint = link_exists(Some(&ens), &peer);
                let writer = NetworkWriter::acquire(&network).unwrap();
                let ready = writer
                    .endpoints_ready(std::slice::from_ref(&endpoint))
                    .unwrap();
                drop(writer);

                // Keep this ignored integration test safe to rerun after a failure.
                let _ = remove_link(Some(&router), &host);
                let _ = remove_link(Some(&ens), &peer);
                let _ = remove_link(None, &host);
                let _ = remove_link(None, &peer);
                remove_network(&network, std::slice::from_ref(&endpoint)).unwrap();

                assert!(
                    recovery.is_ok(),
                    "staged veth recovery failed: {recovery:?}"
                );
                assert!(!staged_router, "staged router veth end was left behind");
                assert!(!staged_endpoint, "staged endpoint veth end was left behind");
                assert!(ready, "recovered final veth pair was not ready");
            }
        }

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn linux_backend_preserves_an_unowned_staging_interface_name() {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let network = format!("staged-link-collision-{nonce:x}");
            let (config, endpoint) = fixture(network.clone());
            let router = router_namespace_name(&network);
            let rif = router_if(&endpoint);
            let host = host_if(&endpoint);

            reconcile(&config, std::slice::from_ref(&endpoint)).unwrap();
            checked("ip", &["-n", &router, "link", "del", "dev", &rif]).unwrap();
            checked("ip", &["link", "add", &host, "type", "dummy"]).unwrap();

            let recovery = reconcile(&config, std::slice::from_ref(&endpoint));
            let collision_survived = link_exists(None, &host);
            let _ = remove_link(None, &host);
            remove_network(&network, std::slice::from_ref(&endpoint)).unwrap();

            assert!(collision_survived, "recovery deleted an unowned interface");
            assert!(recovery.is_err(), "recovery accepted an unowned interface");
        }

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn linux_backend_preserves_an_unowned_veth_at_the_router_interface_name() {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let network = format!("router-link-collision-{nonce:x}");
            let (config, endpoint) = fixture(network.clone());
            let router = router_namespace_name(&network);
            let rif = router_if(&endpoint);
            let foreign_host = format!("f{:012x}", nonce & 0x0000_ffff_ffff_ffff);
            let foreign_peer = format!("g{:012x}", nonce & 0x0000_ffff_ffff_ffff);

            reconcile(&config, std::slice::from_ref(&endpoint)).unwrap();
            checked("ip", &["-n", &router, "link", "del", "dev", &rif]).unwrap();
            checked(
                "ip",
                &[
                    "link",
                    "add",
                    &foreign_host,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    &foreign_peer,
                ],
            )
            .unwrap();
            checked("ip", &["link", "set", &foreign_host, "netns", &router]).unwrap();
            checked(
                "ip",
                &["-n", &router, "link", "set", &foreign_host, "name", &rif],
            )
            .unwrap();

            let recovery = reconcile(&config, std::slice::from_ref(&endpoint));
            let collision_survived = link_exists(None, &foreign_peer);
            let _ = remove_link(Some(&router), &rif);
            let _ = remove_link(None, &foreign_peer);
            remove_network(&network, std::slice::from_ref(&endpoint)).unwrap();

            assert!(collision_survived, "recovery deleted an unowned veth pair");
            assert!(recovery.is_err(), "recovery accepted an unowned veth pair");
        }

        #[test]
        #[ignore = "requires root, iproute2, nftables, and private DNS listener support"]
        fn linux_backend_repairs_endpoint_resolver_file_drift() {
            let network = format!("resolver-recovery-{}", std::process::id());
            let (mut config, endpoint) = fixture(network.clone());
            config.dns = Some(vnet_core::DnsSpec {
                enabled: true,
                domain: "example.test".into(),
                forwarding: Vec::new(),
            });
            let endpoints = [endpoint.clone()];
            reconcile(&config, &endpoints).unwrap();
            let path = resolver_path(&endpoint);
            let writer = NetworkWriter::acquire(&network).unwrap();
            assert!(writer.dns_state_ready(&config, &endpoints).unwrap());
            fs::write(&path, "nameserver 127.0.0.1\n").unwrap();
            assert!(!writer.dns_state_ready(&config, &endpoints).unwrap());
            drop(writer);

            reconcile(&config, &endpoints).unwrap();
            let writer = NetworkWriter::acquire(&network).unwrap();
            assert!(writer.dns_state_ready(&config, &endpoints).unwrap());
            drop(writer);
            remove_network(&network, &endpoints).unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::remove_network;
#[cfg(target_os = "linux")]
pub use linux::{
    doctor, endpoint_namespace, network_writer_lock, reconcile, remove_endpoint,
    router_namespace_name, run_in_endpoint, validate_endpoints,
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
