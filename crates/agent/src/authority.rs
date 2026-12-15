//! Stage an authenticated authority under the network writer lock.
use super::{
    AuthorityPayload, LocalNode, Peer, PullResponse, RemoteAgentConfig, RemoteAgentError as Error,
    ReportStatus, fresh_challenge,
};
use crate::{DecisionAuditConfig, DecisionCollectorHandle};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use vnet_core::{Endpoint, NetworkConfig, PeeringNetworkSpec};
use vnet_dataplane::{
    DecisionCaptureConfig, LeaseGateState, RemoteNetworkWriter, router_namespace_name,
};
use vnet_decision_audit::{CollectorConfig, CollectorStatus, DecisionStore};
use vnet_overlay::{
    InterfaceName, LinuxBackend, NamespaceName, NodeIdentity, OverlayConfig, OverlayContext,
    PeerConfig, PrivateKey, PublicKey, SocketNamespace,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedAuthority {
    controller: String,
    node: String,
    network: String,
    revision: i64,
    digest: String,
}

impl AcceptedAuthority {
    fn check_previous(&self, previous: &Self) -> Result<(), Error> {
        if self.controller != previous.controller
            || self.node != previous.node
            || self.network != previous.network
            || self.revision < previous.revision
            || (self.revision == previous.revision && self.digest != previous.digest)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn load(path: &Path) -> Result<Option<Self>, Error> {
        // The directory protects the name as well as the file. Never follow a
        // directory symlink or allow another user to replace the watermark.
        let directory = state_directory(path)?;
        let directory = std::path::absolute(directory)?;
        let uid = unsafe { libc::geteuid() };
        if directory
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        {
            return Err(Error::Config(
                "accepted state path cannot traverse parent directories",
            ));
        }
        for ancestor in directory.ancestors() {
            let meta = fs::symlink_metadata(ancestor)?;
            // A sticky ancestor such as /tmp protects each trusted child name.
            // The immediate parent must also protect an as-yet absent file.
            let sticky_ancestor = ancestor != directory && meta.mode() & 0o1000 != 0;
            if !meta.is_dir()
                || (meta.uid() != uid && meta.uid() != 0)
                || (!sticky_ancestor && meta.mode() & 0o022 != 0)
            {
                return Err(Error::Config(
                    "accepted state requires a protected directory path",
                ));
            }
        }
        let file = match restricted_file(path, 4096) {
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        let mut bytes = Vec::new();
        file.take(4097).read_to_end(&mut bytes)?;
        if bytes.len() > 4096 {
            return Err(Error::Config("accepted state exceeds size limit"));
        }
        let record: Self = serde_json::from_slice(&bytes)
            .map_err(|_| Error::Config("invalid accepted authority state"))?;
        if record.revision <= 0
            || record.digest.len() != 64
            || !record
                .digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(Error::Config("invalid accepted authority state"));
        }
        Ok(Some(record))
    }
    fn persist(&self, path: &Path) -> Result<(), Error> {
        let directory = state_directory(path)?;
        let temp = directory.join(format!(".vnet-{}.tmp", fresh_challenge()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let result = (|| -> Result<(), Error> {
            file.write_all(
                &serde_json::to_vec(self).map_err(|_| Error::Config("invalid authority state"))?,
            )?;
            file.sync_all()?;
            fs::rename(&temp, path)?;
            File::open(directory)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

fn state_directory(path: &Path) -> Result<&Path, Error> {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(Error::Config(
            "accepted state must include its protected parent directory",
        ))
}

pub(super) fn restricted_file(path: &Path, max_bytes: u64) -> Result<File, Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.mode() & 0o7177 != 0
        || m.uid() != unsafe { libc::geteuid() }
        || m.len() > max_bytes
    {
        return Err(Error::Config(
            "protected file must be a bounded, owner-only regular file",
        ));
    }
    Ok(file)
}

pub(super) fn private_key(path: &Path) -> Result<PrivateKey, Error> {
    let mut bytes = String::new();
    restricted_file(path, 46)?
        .take(47)
        .read_to_string(&mut bytes)?;
    let key = bytes
        .strip_suffix("\r\n")
        .or_else(|| bytes.strip_suffix('\n'))
        .unwrap_or(&bytes);
    Ok(PrivateKey::parse(key)?)
}

fn context(cfg: &RemoteAgentConfig) -> Result<OverlayContext, Error> {
    Ok(OverlayContext::new(
        InterfaceName::new("vnet-wg0")?,
        Some(NamespaceName::new(router_namespace_name(&cfg.network))?),
        254,
    )
    .with_socket_namespace(SocketNamespace::Root)
    .with_owner(NodeIdentity::new(&cfg.node)?))
}

fn overlay_config(
    cfg: &RemoteAgentConfig,
    network_config: &NetworkConfig,
    local: LocalNode,
    mut peers: Vec<Peer>,
    direct_peers: &[super::DirectPeer],
) -> Result<OverlayConfig, Error> {
    let key = private_key(&cfg.wireguard_private_key)?;
    if local.identity != cfg.node
        || local.tunnel_public_key != key.public_key().as_str()
        || local.allowed_prefixes.is_empty()
        || local.endpoint.is_some_and(|e| e.port() == 0)
    {
        return Err(Error::Authority(
            "local WireGuard identity does not match the snapshot".into(),
        ));
    }
    let mut direct_networks = std::collections::BTreeSet::new();
    let mut direct_prefixes = Vec::new();
    for direct in direct_peers {
        if direct.network == cfg.network
            || direct.cidr.trunc() != direct.cidr
            || !direct_networks.insert(direct.network.as_str())
            || direct.subnets.is_empty()
        {
            return Err(Error::Authority("invalid direct peering snapshot".into()));
        }
        vnet_core::validate_name(&direct.network).map_err(|e| Error::Authority(e.to_string()))?;
        for subnet in &direct.subnets {
            vnet_core::validate_name(&subnet.name).map_err(|e| Error::Authority(e.to_string()))?;
            if subnet.cidr.trunc() != subnet.cidr
                || !direct.cidr.contains(&subnet.cidr.network())
                || !direct.cidr.contains(&subnet.cidr.broadcast())
                || network_config
                    .subnets
                    .iter()
                    .any(|local| cidrs_overlap(local.cidr, subnet.cidr))
                || direct_prefixes
                    .iter()
                    .any(|prefix| cidrs_overlap(*prefix, subnet.cidr))
            {
                return Err(Error::Authority(
                    "direct peer subnets are invalid or overlap another network".into(),
                ));
            }
            direct_prefixes.push(subnet.cidr);
        }
        for policy in &direct.policies {
            if !((policy.source_network == cfg.network
                && policy.destination_network == direct.network)
                || (policy.destination_network == cfg.network
                    && policy.source_network == direct.network))
            {
                return Err(Error::Authority(
                    "peering policy references a network outside this direct peering".into(),
                ));
            }
            let subnet_exists = |network: &str, name: &str| {
                if network == cfg.network {
                    network_config
                        .subnets
                        .iter()
                        .any(|subnet| subnet.name == name)
                } else {
                    direct.subnets.iter().any(|subnet| subnet.name == name)
                }
            };
            if !subnet_exists(&policy.source_network, &policy.source_subnet)
                || !subnet_exists(&policy.destination_network, &policy.destination_subnet)
            {
                return Err(Error::Authority(
                    "peering policy references an unknown subnet".into(),
                ));
            }
        }
        for mut peer in direct.nodes.clone() {
            if peer.allowed_prefixes.is_empty()
                || peer.endpoint.is_some_and(|e| e.port() == 0)
                || peer.allowed_prefixes.iter().any(|prefix| {
                    !direct.subnets.iter().any(|subnet| {
                        subnet.cidr.contains(&prefix.network())
                            && subnet.cidr.contains(&prefix.broadcast())
                    })
                })
            {
                return Err(Error::Authority(
                    "direct peer node has invalid or out-of-network prefixes".into(),
                ));
            }
            peer.identity = format!("{}::{}", direct.network, peer.identity);
            peers.push(peer);
        }
    }
    let mut desired = Vec::with_capacity(peers.len());
    for peer in peers {
        if peer.identity == local.identity
            || peer.endpoint.is_some_and(|e| e.port() == 0)
            || peer.allowed_prefixes.iter().any(|p| {
                local
                    .allowed_prefixes
                    .iter()
                    .any(|l| l.contains(&p.network()) || p.contains(&l.network()))
            })
        {
            return Err(Error::Authority(
                "invalid or overlapping peer authorization".into(),
            ));
        }
        let keepalive = peer.endpoint.map(|_| 25);
        desired.push(PeerConfig::new(
            NodeIdentity::new(peer.identity)?,
            PublicKey::parse(peer.tunnel_public_key)?,
            peer.endpoint,
            peer.allowed_prefixes.into_iter().collect(),
            keepalive,
        )?);
    }
    Ok(
        OverlayConfig::new(context(cfg)?, key, Some(cfg.listen_port), desired)?
            .with_local_addresses(cfg.tunnel_addresses.iter().copied().collect())?
            .with_mtu(cfg.tunnel_mtu)?,
    )
}

fn cidrs_overlap(left: ipnet::IpNet, right: ipnet::IpNet) -> bool {
    match (left, right) {
        (ipnet::IpNet::V4(a), ipnet::IpNet::V4(b)) => {
            a.contains(&b.network()) || b.contains(&a.network())
        }
        (ipnet::IpNet::V6(a), ipnet::IpNet::V6(b)) => {
            a.contains(&b.network()) || b.contains(&a.network())
        }
        _ => false,
    }
}

#[derive(Default)]
pub(super) struct Session {
    pub(super) applied_revision: Option<i64>,
    accepted: Option<AcceptedAuthority>,
    // A disk watermark alone is never evidence of an applied data plane.
    policy_fingerprint: Option<String>,
    pub(super) overlay_configured_at: Option<Instant>,
    capture: Option<ActiveCapture>,
    capture_policy: Option<CapturePolicy>,
}

impl Session {
    #[cfg(test)]
    pub(super) fn capture_is_active(&self) -> bool {
        self.capture.is_some() && self.capture_policy.is_some()
    }
}

struct ActiveCapture {
    identity: (u64, u64),
    generation: u64,
    fingerprint: String,
    collector: Box<dyn DecisionCollectorHandle>,
}

#[derive(Clone)]
struct CapturePolicy {
    config: NetworkConfig,
    endpoints: Vec<Endpoint>,
    policy_endpoints: Vec<Endpoint>,
    peers: Vec<super::DirectPeer>,
}

const OVERLAY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ProcessLifetime {
    OneShot,
    Resident,
}

pub(super) trait RouterWriter {
    fn close(&self) -> Result<(), Error>;
    fn arm(&self, remaining: &dyn Fn() -> Result<Duration, Error>) -> Result<(), Error>;
    fn gate(&self) -> Result<LeaseGateState, Error>;
    fn policy(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        removed: &[Endpoint],
        direct_peers: &[super::DirectPeer],
    ) -> Result<(), Error>;
    fn capture_namespace_identity(&self, _network: &str) -> Result<(u64, u64), Error> {
        Err(Error::Config(
            "decision capture is unavailable for this router writer",
        ))
    }
    fn update_decision_capture(
        &self,
        _config: &NetworkConfig,
        _endpoints: &[Endpoint],
        _policy_endpoints: &[Endpoint],
        _peers: &[PeeringNetworkSpec],
        _capture: Option<DecisionCaptureConfig>,
        _expected: (&str, (u64, u64)),
    ) -> Result<(), Error> {
        Err(Error::Config(
            "decision capture is unavailable for this router writer",
        ))
    }
    fn clear_decision_capture(&self) -> Result<(), Error> {
        Err(Error::Config(
            "decision capture is unavailable for this router writer",
        ))
    }
    fn enforcement_fingerprint(&self, config: &NetworkConfig) -> Result<String, Error> {
        self.policy_health(config)
    }
    fn start_decision_collector(
        &self,
        _store: DecisionStore,
        _config: CollectorConfig,
    ) -> Result<Box<dyn DecisionCollectorHandle>, Error> {
        Err(Error::Config(
            "decision capture is unavailable for this router writer",
        ))
    }
    fn overlay(&self, desired: &OverlayConfig) -> Result<(), Error>;
    fn inspect_overlay(&self, desired: &OverlayConfig) -> Result<bool, Error>;
    fn tunnel_healthy(
        &self,
        desired: &OverlayConfig,
        configured_for: Duration,
    ) -> Result<bool, Error>;
    fn endpoint_state_ready(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, Error>;
    fn policy_health(&self, config: &NetworkConfig) -> Result<String, Error>;
    fn gateway_ready(
        &self,
        _config: &NetworkConfig,
        _endpoints: &[Endpoint],
    ) -> Result<bool, Error> {
        Ok(false)
    }
    fn owns_dns(&self) -> bool;
    fn dns(&self, config: &NetworkConfig) -> Result<bool, Error>;
    fn dns_state_ready(
        &self,
        config: &NetworkConfig,
        _endpoints: &[Endpoint],
    ) -> Result<bool, Error> {
        self.dns(config)
    }
    fn retire(&self, context: &OverlayContext) -> Result<(), Error>;
    fn remove(&self, endpoints: &[Endpoint]) -> Result<(), Error>;
}

impl RouterWriter for RemoteNetworkWriter<'_> {
    fn close(&self) -> Result<(), Error> {
        Ok(self.close()?)
    }
    fn arm(&self, remaining: &dyn Fn() -> Result<Duration, Error>) -> Result<(), Error> {
        match self.arm_with_remaining(|| remaining().ok()) {
            Err(vnet_dataplane::DataplaneError::LeaseExpired) => Err(Error::Expired),
            other => Ok(other?),
        }
    }
    fn gate(&self) -> Result<LeaseGateState, Error> {
        Ok(self.inspect()?)
    }
    fn policy(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        removed: &[Endpoint],
        direct_peers: &[super::DirectPeer],
    ) -> Result<(), Error> {
        let peers = direct_peers
            .iter()
            .map(|peer| vnet_core::PeeringNetworkSpec {
                network: peer.network.clone(),
                subnets: peer.subnets.clone(),
                policies: peer.policies.clone(),
                endpoints: peer.endpoints.clone(),
            })
            .collect::<Vec<_>>();
        Ok(self.reconcile_with_policy_endpoints(
            config,
            endpoints,
            policy_endpoints,
            removed,
            &peers,
        )?)
    }
    fn capture_namespace_identity(&self, network: &str) -> Result<(u64, u64), Error> {
        Ok(self.decision_capture_namespace_identity_for(network)?)
    }
    fn update_decision_capture(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        policy_endpoints: &[Endpoint],
        peers: &[PeeringNetworkSpec],
        capture: Option<DecisionCaptureConfig>,
        expected: (&str, (u64, u64)),
    ) -> Result<(), Error> {
        Ok(RemoteNetworkWriter::update_decision_capture(
            self,
            config,
            endpoints,
            policy_endpoints,
            peers,
            capture,
            expected,
        )?)
    }
    fn clear_decision_capture(&self) -> Result<(), Error> {
        Ok(RemoteNetworkWriter::clear_decision_capture(self)?)
    }
    fn enforcement_fingerprint(&self, config: &NetworkConfig) -> Result<String, Error> {
        Ok(RemoteNetworkWriter::enforcement_fingerprint(self, config)?)
    }
    fn start_decision_collector(
        &self,
        store: DecisionStore,
        config: CollectorConfig,
    ) -> Result<Box<dyn DecisionCollectorHandle>, Error> {
        #[cfg(target_os = "linux")]
        {
            struct Handle(vnet_decision_audit::AsyncDecisionCollector);
            impl DecisionCollectorHandle for Handle {
                fn status(&self) -> CollectorStatus {
                    self.0.status()
                }
                fn is_running(&self) -> bool {
                    self.0.is_running()
                }
                fn is_ready_for(&self, generation: u64, fingerprint: &str) -> bool {
                    self.0.is_ready_for(generation, fingerprint)
                }
                fn update_context(
                    &self,
                    generation: u64,
                    fingerprint: String,
                ) -> Result<(), String> {
                    self.0
                        .update_context(generation, fingerprint)
                        .map_err(|e| e.to_string())
                }
                fn request_stop(&self) {
                    self.0.request_stop();
                }
                fn stop_and_join(&mut self) {
                    self.0.stop_and_join();
                }
            }
            let namespace = router_namespace_name(&config.network_id);
            let collector =
                vnet_decision_audit::AsyncDecisionCollector::start_in_network_namespace(
                    &namespace, store, config,
                )
                .map_err(|error| Error::Authority(error.to_string()))?;
            Ok(Box::new(Handle(collector)))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (store, config);
            Err(Error::Config(
                "decision capture requires Linux networking support",
            ))
        }
    }
    fn overlay(&self, desired: &OverlayConfig) -> Result<(), Error> {
        vnet_overlay::reconcile(&mut LinuxBackend::new(), desired)
            .map_err(|e| Error::Authority(e.to_string()))
    }
    fn inspect_overlay(&self, desired: &OverlayConfig) -> Result<bool, Error> {
        Ok(vnet_overlay::is_applied(&mut LinuxBackend::new(), desired)?)
    }
    fn tunnel_healthy(
        &self,
        desired: &OverlayConfig,
        configured_for: Duration,
    ) -> Result<bool, Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Config("system clock is before the Unix epoch"))?
            .as_secs();
        Ok(vnet_overlay::tunnel_healthy(
            &mut LinuxBackend::new(),
            desired,
            configured_for,
            now,
            OVERLAY_HANDSHAKE_TIMEOUT,
        )?)
    }
    fn endpoint_state_ready(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, Error> {
        Ok(RemoteNetworkWriter::endpoint_state_ready(
            self, config, endpoints,
        )?)
    }
    fn policy_health(&self, config: &NetworkConfig) -> Result<String, Error> {
        <Self as RouterWriter>::enforcement_fingerprint(self, config)
    }
    fn gateway_ready(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<bool, Error> {
        Ok(self.gateway_ready(config, endpoints)?)
    }
    fn owns_dns(&self) -> bool {
        self.owns_dns()
    }
    fn dns(&self, config: &NetworkConfig) -> Result<bool, Error> {
        Ok(!config.dns.as_ref().is_some_and(|dns| dns.enabled) || self.dns_ready(config)?)
    }
    fn dns_state_ready(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
    ) -> Result<bool, Error> {
        Ok(self.dns_state_ready(config, endpoints)?)
    }
    fn retire(&self, context: &OverlayContext) -> Result<(), Error> {
        if self.router_present()? {
            LinuxBackend::new().retire_member(context)?;
        }
        Ok(())
    }
    fn remove(&self, endpoints: &[Endpoint]) -> Result<(), Error> {
        Ok(self.remove_network(endpoints)?)
    }
}

fn stop_capture(session: &mut Session) {
    stop_collector(session);
    session.capture_policy = None;
}

fn stop_collector(session: &mut Session) {
    if let Some(capture) = session.capture.take() {
        capture.collector.request_stop();
    }
}

fn stop_collector_and_join(session: &mut Session) {
    if let Some(mut capture) = session.capture.take() {
        capture.collector.stop_and_join();
    }
}

/// Close and strip observational rules before the resident remote agent exits.
/// The gate is closed by the caller before this function is invoked.
pub(super) fn shutdown_capture(
    session: &mut Session,
    writer: &impl RouterWriter,
) -> Result<(), Error> {
    let restore = writer.clear_decision_capture();
    stop_capture(session);
    restore
}

pub(super) fn close_and_shutdown_capture(
    session: &mut Session,
    writer: &impl RouterWriter,
) -> Result<(), Error> {
    let close = writer.close();
    let cleanup = shutdown_capture(session, writer);
    close.and(cleanup)
}

pub(super) fn join_capture_shutdown(session: &mut Session) {
    stop_collector_and_join(session);
    session.capture_policy = None;
}

pub(super) fn stop_capture_only(session: &mut Session) {
    stop_capture(session);
}

fn ensure_capture_listener(
    session: &mut Session,
    writer: &impl RouterWriter,
    audit: &DecisionAuditConfig,
    policy: &CapturePolicy,
    revision: u64,
    fingerprint: String,
) -> Result<bool, Error> {
    let identity = writer.capture_namespace_identity(&policy.config.network.name)?;
    if let Some(active) = session.capture.as_mut() {
        match active.collector.status() {
            CollectorStatus::Starting | CollectorStatus::Running => {
                if active.identity != identity {
                    active.collector.request_stop();
                    return Ok(false);
                }
                active
                    .collector
                    .update_context(revision, fingerprint.clone())
                    .map_err(Error::Authority)?;
                active.generation = revision;
                active.fingerprint = fingerprint.clone();
                return Ok(active.collector.is_ready_for(revision, &fingerprint));
            }
            CollectorStatus::Stopping => return Ok(false),
            CollectorStatus::Failed(_) | CollectorStatus::Stopped => {
                stop_collector(session);
            }
        }
    }
    let config = CollectorConfig {
        group: audit.group,
        host_id: audit.host_id.clone(),
        network_id: policy.config.network.name.clone(),
        applied_revision: revision,
        enforcement_fingerprint: fingerprint.clone(),
        ..CollectorConfig::default()
    };
    let collector = writer.start_decision_collector(audit.store.clone(), config)?;
    let ready = collector.is_ready_for(revision, &fingerprint);
    session.capture = Some(ActiveCapture {
        identity,
        generation: revision,
        fingerprint,
        collector,
    });
    // Startup and namespace setup run on the lifecycle worker. The first
    // application must not wait for optional NFLOG readiness before arming.
    Ok(ready)
}

fn configure_capture(
    session: &mut Session,
    writer: &impl RouterWriter,
    audit: &DecisionAuditConfig,
    policy: &CapturePolicy,
    revision: u64,
    fingerprint: String,
) -> Result<bool, Error> {
    let ready = match ensure_capture_listener(
        session,
        writer,
        audit,
        policy,
        revision,
        fingerprint.clone(),
    ) {
        Ok(ready) => ready,
        Err(error) => {
            // Collection is optional. A missing listener must not close a
            // healthy enforcement lease; retry during the next renewal.
            stop_collector(session);
            eprintln!("vnet-agent remote decision collector unavailable: {error}");
            return Ok(false);
        }
    };
    if !ready {
        return Ok(false);
    }
    let Some(identity) = session.capture.as_ref().map(|capture| capture.identity) else {
        return Ok(false);
    };
    let peers = policy
        .peers
        .iter()
        .map(|peer| PeeringNetworkSpec {
            network: peer.network.clone(),
            subnets: peer.subnets.clone(),
            policies: peer.policies.clone(),
            endpoints: peer.endpoints.clone(),
        })
        .collect::<Vec<_>>();
    if let Err(error) = writer.update_decision_capture(
        &policy.config,
        &policy.endpoints,
        &policy.policy_endpoints,
        &peers,
        Some(DecisionCaptureConfig {
            group: audit.group,
            generation: revision,
        }),
        (&fingerprint, identity),
    ) {
        // The observer transaction is atomic. Before treating its failure as
        // optional, prove the existing enforcement and listener namespace are
        // still the ones validated above.
        if writer.capture_namespace_identity(&policy.config.network.name)? != identity
            || writer.policy_health(&policy.config)? != fingerprint
        {
            return Err(error);
        }
        eprintln!("vnet-agent remote decision observers unavailable: {error}");
        stop_collector(session);
        return Ok(false);
    }
    session.capture_policy = Some(policy.clone());
    Ok(true)
}

fn scoped_endpoints(cfg: &RemoteAgentConfig, endpoints: &[Endpoint]) -> bool {
    endpoints.iter().all(|e| e.network == cfg.network)
}

fn network_config_for_node(config: &NetworkConfig, node_identity: &str) -> NetworkConfig {
    let mut local = config.clone();
    if local
        .gateway
        .as_ref()
        .and_then(|gateway| gateway.node_identity.as_deref())
        .is_some_and(|owner| owner != node_identity)
    {
        local.gateway = None;
    }
    local
}

pub(super) fn apply(
    cfg: &RemoteAgentConfig,
    session: &mut Session,
    response: &PullResponse,
    writer: &impl RouterWriter,
    lifetime: ProcessLifetime,
    elapsed: impl Fn() -> Result<Duration, Error>,
) -> Result<ReportStatus, Error> {
    let duration = Duration::from_secs(response.duration_seconds.min(cfg.max_lease_seconds).into());
    let remaining = || {
        duration
            .checked_sub(elapsed()?)
            .filter(|d| d.as_millis() > 0)
            .ok_or(Error::Expired)
    };
    remaining()?;
    let accepted = AcceptedAuthority {
        controller: response.controller.clone(),
        node: response.node.clone(),
        network: response.network.clone(),
        revision: response.revision,
        digest: response.digest.clone(),
    };
    let previous = match AcceptedAuthority::load(&cfg.accepted_state) {
        Ok(value) => value,
        Err(error) => {
            session.policy_fingerprint = None;
            writer.close()?;
            return Err(error);
        }
    };
    if let Some(cached) = &session.accepted
        && previous
            .as_ref()
            .is_none_or(|disk| disk.check_previous(cached).is_err())
    {
        session.policy_fingerprint = None;
        writer.close()?;
        return Err(Error::Config(
            "accepted state disappeared or regressed on disk",
        ));
    }
    if let Some(previous) = &previous {
        accepted.check_previous(previous)?;
    }
    let changed = previous.as_ref() != Some(&accepted);
    let payload = serde_json::from_value::<AuthorityPayload>(response.payload.clone())
        .map_err(|e| Error::InvalidSnapshot(e.to_string()))?;
    let arm = || {
        writer.arm(&remaining)?;
        // Kernel verification in arm can also consume the last milliseconds.
        remaining()?;
        Ok::<_, Error>(())
    };
    let result = (|| match payload {
        AuthorityPayload::Withdrawn {
            schema_version: 1,
            endpoints,
        } if scoped_endpoints(cfg, &endpoints) => {
            writer.close()?;
            session.policy_fingerprint = None;
            accepted.persist(&cfg.accepted_state)?;
            session.accepted = Some(accepted);
            writer.retire(&context(cfg)?)?;
            writer.remove(&endpoints)?;
            stop_capture(session);
            session.applied_revision = None;
            Ok(ReportStatus::Withdrawn)
        }
        AuthorityPayload::Present {
            schema_version: 1,
            network_config,
            endpoints,
            policy_endpoints,
            removed_endpoints,
            local_node,
            peers,
            direct_peers,
        } if network_config.network.name == cfg.network
            && scoped_endpoints(cfg, &endpoints)
            && policy_endpoints
                .as_deref()
                .is_none_or(|values| scoped_endpoints(cfg, values))
            && scoped_endpoints(cfg, &removed_endpoints) =>
        {
            if local_node.identity != cfg.node {
                return Err(Error::InvalidSnapshot("local node mismatch".into()));
            }
            vnet_core::validate_config(&network_config)
                .map_err(|e| Error::InvalidSnapshot(e.to_string()))?;
            validate_direct_peer_inventory(&network_config, &direct_peers)?;
            let node_network_config =
                network_config_for_node(&network_config, &local_node.identity);
            let desired =
                overlay_config(cfg, &node_network_config, local_node, peers, &direct_peers)?;
            let dns_ready = || {
                if lifetime == ProcessLifetime::OneShot
                    && network_config.dns.as_ref().is_some_and(|dns| dns.enabled)
                    && writer.owns_dns()
                {
                    return Err(Error::Config(
                        "private DNS is owned by the exiting one-shot agent; run the resident agent",
                    ));
                }
                writer.dns_state_ready(&network_config, &endpoints)
            };
            let gateway_ready = || {
                if node_network_config
                    .gateway
                    .as_ref()
                    .is_some_and(|gateway| gateway.enabled)
                {
                    writer.gateway_ready(&node_network_config, &endpoints)
                } else {
                    Ok(true)
                }
            };
            if !changed
                && session.accepted.as_ref() == Some(&accepted)
                && let Some(policy) = &session.policy_fingerprint
            {
                let gate = writer.gate()?;
                if gate.installed
                    && gate.open_ipv4
                    && gate.open_ipv6
                    && writer.inspect_overlay(&desired)?
                    && writer.endpoint_state_ready(&node_network_config, &endpoints)?
                    && dns_ready()?
                    && gateway_ready()?
                    && writer
                        .policy_health(&node_network_config)
                        .is_ok_and(|actual| actual == *policy)
                {
                    let configured_for = session
                        .overlay_configured_at
                        .map(|configured| configured.elapsed())
                        .unwrap_or_default();
                    let tunnel_healthy = writer.tunnel_healthy(&desired, configured_for)?;
                    if let Some(audit) = &cfg.decision_audit {
                        let enforcement = policy.clone();
                        let policy = CapturePolicy {
                            config: node_network_config.clone(),
                            endpoints: endpoints.to_vec(),
                            policy_endpoints: policy_endpoints
                                .as_deref()
                                .unwrap_or(&endpoints)
                                .to_vec(),
                            peers: direct_peers.to_vec(),
                        };
                        configure_capture(
                            session,
                            writer,
                            audit,
                            &policy,
                            u64::try_from(response.revision).map_err(|_| {
                                Error::InvalidSnapshot("invalid policy revision".into())
                            })?,
                            enforcement.clone(),
                        )?;
                        if writer.policy_health(&node_network_config)? != enforcement {
                            return Err(Error::Authority(
                                "decision capture changed enforcement policy".into(),
                            ));
                        }
                    }
                    arm()?;
                    return Ok(if tunnel_healthy {
                        ReportStatus::Applied
                    } else {
                        ReportStatus::Degraded
                    });
                }
            }
            // Retain the old handshake grace only when this session has a
            // verified applied policy. A failed newer revision clears that
            // fingerprint, so its retry starts a fresh grace period.
            let preserve_overlay_clock = !changed
                && session.policy_fingerprint.is_some()
                && session.overlay_configured_at.is_some();
            writer.close()?;
            session.policy_fingerprint = None;
            accepted.persist(&cfg.accepted_state)?;
            session.accepted = Some(accepted);
            // The uncaptured replacement removes any prior generation's log
            // rules while the lease gate is closed.
            stop_capture(session);
            let policy_endpoints = policy_endpoints
                .map(|policy_endpoints| policy_endpoints.into_vec())
                .unwrap_or_else(|| endpoints.clone());
            writer.policy(
                &node_network_config,
                &endpoints,
                &policy_endpoints,
                &removed_endpoints,
                &direct_peers,
            )?;
            writer.overlay(&desired)?;
            // A same-revision repair must not restart the first-handshake
            // grace period. Otherwise repeated inspection drift can keep a
            // dead tunnel reporting healthy forever.
            if !preserve_overlay_clock {
                session.overlay_configured_at = Some(Instant::now());
            }
            let gate = writer.gate()?;
            if !gate.installed {
                return Err(Error::Authority(
                    "staged lease gate is not installed".into(),
                ));
            }
            if gate.open_ipv4 || gate.open_ipv6 {
                return Err(Error::Authority(
                    "staged lease gate unexpectedly permits traffic".into(),
                ));
            }
            if !dns_ready()? {
                return Err(Error::Authority(
                    "staged DNS owner or endpoint resolver state is unhealthy".into(),
                ));
            }
            if !gateway_ready()? {
                return Err(Error::Authority("staged gateway state is unhealthy".into()));
            }
            if !writer.inspect_overlay(&desired)? {
                return Err(Error::Authority("staged overlay is unhealthy".into()));
            }
            if !writer.endpoint_state_ready(&node_network_config, &endpoints)? {
                return Err(Error::Authority(
                    "staged endpoint state is unhealthy".into(),
                ));
            }
            let configured_for = session
                .overlay_configured_at
                .map(|configured| configured.elapsed())
                .unwrap_or_default();
            let tunnel_healthy = writer.tunnel_healthy(&desired, configured_for)?;
            let policy = writer.policy_health(&node_network_config)?;
            if let Some(audit) = &cfg.decision_audit {
                let capture_policy = CapturePolicy {
                    config: node_network_config.clone(),
                    endpoints: endpoints.to_vec(),
                    policy_endpoints: policy_endpoints.to_vec(),
                    peers: direct_peers.to_vec(),
                };
                let revision = u64::try_from(response.revision)
                    .map_err(|_| Error::InvalidSnapshot("invalid policy revision".into()))?;
                configure_capture(
                    session,
                    writer,
                    audit,
                    &capture_policy,
                    revision,
                    policy.clone(),
                )?;
                if writer.policy_health(&node_network_config)? != policy {
                    return Err(Error::Authority(
                        "decision capture changed enforcement policy".into(),
                    ));
                }
            }
            arm()?;
            session.applied_revision = Some(response.revision);
            session.policy_fingerprint = Some(policy);
            Ok(if tunnel_healthy {
                ReportStatus::Applied
            } else {
                ReportStatus::Degraded
            })
        }
        _ => Err(Error::InvalidSnapshot(
            "snapshot schema or network scope is invalid".into(),
        )),
    })();
    if result.is_err() {
        session.policy_fingerprint = None;
        writer.close()?;
        shutdown_capture(session, writer)?;
    }
    result
}

fn validate_direct_peer_inventory(
    local: &NetworkConfig,
    peers: &[super::DirectPeer],
) -> Result<(), Error> {
    let mut peer_names = std::collections::BTreeSet::new();
    for peer in peers {
        if !peer_names.insert(peer.network.as_str()) {
            return Err(Error::InvalidSnapshot(format!(
                "duplicate direct peer network `{}`",
                peer.network
            )));
        }
        let mut endpoint_ids = std::collections::BTreeSet::new();
        for endpoint in &peer.endpoints {
            if endpoint.id.len() != 32
                || !endpoint
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(Error::InvalidSnapshot(format!(
                    "peer `{}` contains an invalid endpoint ID",
                    peer.network
                )));
            }
            if !endpoint_ids.insert(endpoint.id.as_str()) {
                return Err(Error::InvalidSnapshot(format!(
                    "peer `{}` contains duplicate endpoint IDs",
                    peer.network
                )));
            }
            let subnet = peer
                .subnets
                .iter()
                .find(|subnet| subnet.name == endpoint.subnet)
                .ok_or_else(|| {
                    Error::InvalidSnapshot(format!(
                        "peer endpoint `{}` references unknown subnet `{}`",
                        endpoint.id, endpoint.subnet
                    ))
                })?;
            if !subnet.cidr.contains(&endpoint.address) {
                return Err(Error::InvalidSnapshot(format!(
                    "peer endpoint `{}` address is outside subnet `{}`",
                    endpoint.id, endpoint.subnet
                )));
            }
        }
        for policy in &peer.policies {
            for (network, subnet, endpoint_id) in [
                (
                    policy.source_network.as_str(),
                    policy.source_subnet.as_str(),
                    policy.source_endpoint_id.as_deref(),
                ),
                (
                    policy.destination_network.as_str(),
                    policy.destination_subnet.as_str(),
                    policy.destination_endpoint_id.as_deref(),
                ),
            ] {
                if let Some(endpoint_id) = endpoint_id
                    && (endpoint_id.len() != 32
                        || !endpoint_id
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
                {
                    return Err(Error::InvalidSnapshot(format!(
                        "peer `{}` policy contains an invalid endpoint ID",
                        peer.network
                    )));
                }
                if network == peer.network
                    && let Some(endpoint_id) = endpoint_id
                    && let Some(endpoint) = peer
                        .endpoints
                        .iter()
                        .find(|endpoint| endpoint.id == endpoint_id)
                    && endpoint.subnet != subnet
                {
                    return Err(Error::InvalidSnapshot(format!(
                        "peer policy endpoint `{endpoint_id}` is outside subnet `{subnet}`"
                    )));
                }
            }
        }
        if peer.network == local.network.name {
            return Err(Error::InvalidSnapshot(
                "direct peer inventory contains the local network".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod peer_inventory_tests {
    use super::validate_direct_peer_inventory;
    use crate::remote::DirectPeer;
    use vnet_core::{NetworkConfig, NetworkSpec, SubnetSpec};

    fn local() -> NetworkConfig {
        NetworkConfig {
            network: NetworkSpec {
                name: "blue".into(),
                cidr: "10.0.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![SubnetSpec {
                name: "app".into(),
                cidr: "10.0.1.0/24".parse().unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        }
    }

    fn peer() -> DirectPeer {
        DirectPeer {
            network: "green".into(),
            cidr: "10.1.0.0/16".parse().unwrap(),
            subnets: vec![SubnetSpec {
                name: "db".into(),
                cidr: "10.1.1.0/24".parse().unwrap(),
            }],
            policies: vec![],
            endpoints: vec![vnet_core::PeeringEndpointSpec {
                id: "0123456789abcdef0123456789abcdef".into(),
                subnet: "db".into(),
                address: "10.1.1.9".parse().unwrap(),
            }],
            nodes: vec![],
        }
    }

    #[test]
    fn peer_endpoint_inventory_requires_unique_ids_and_matching_subnets() {
        let local = local();
        let valid = peer();
        assert!(validate_direct_peer_inventory(&local, std::slice::from_ref(&valid)).is_ok());

        let mut duplicate = valid.clone();
        duplicate.endpoints.push(duplicate.endpoints[0].clone());
        assert!(validate_direct_peer_inventory(&local, &[duplicate]).is_err());

        let mut unknown_subnet = valid.clone();
        unknown_subnet.endpoints[0].subnet = "missing".into();
        assert!(validate_direct_peer_inventory(&local, &[unknown_subnet]).is_err());

        let mut outside_subnet = valid;
        outside_subnet.endpoints[0].address = "10.2.1.9".parse().unwrap();
        assert!(validate_direct_peer_inventory(&local, &[outside_subnet]).is_err());
    }
}

#[cfg(test)]
mod gateway_projection_tests {
    use super::network_config_for_node;
    use std::net::IpAddr;
    use vnet_core::{
        EgressRuleSpec, GatewaySpec, NetworkConfig, NetworkSpec, Protocol, SubnetSpec,
    };

    fn config(owner: Option<&str>) -> NetworkConfig {
        NetworkConfig {
            network: NetworkSpec {
                name: "blue".into(),
                cidr: "10.0.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![SubnetSpec {
                name: "app".into(),
                cidr: "10.0.1.0/24".parse().unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: Some(GatewaySpec {
                enabled: true,
                node_identity: owner.map(str::to_owned),
                nat: owner.is_none(),
                uplink_interface: Some("uplink0".into()),
                egress: if owner.is_none() {
                    vec![EgressRuleSpec {
                        name: "web-out".into(),
                        source: "app".into(),
                        destination: "0.0.0.0/0".parse().unwrap(),
                        protocol: Protocol::Tcp,
                        ports: vec![443],
                    }]
                } else {
                    vec![]
                },
                ingress: owner.map_or_else(Vec::new, |_| {
                    vec![vnet_core::IngressRuleSpec {
                        endpoint: "web".into(),
                        external_address: IpAddr::V4("192.0.2.4".parse().unwrap()),
                        protocol: Protocol::Tcp,
                        external_port: 443,
                        target_port: 3000,
                    }]
                }),
            }),
        }
    }

    #[test]
    fn gateway_rules_are_projected_only_to_the_owner_node() {
        let config = config(Some("gateway-a"));
        assert!(
            network_config_for_node(&config, "gateway-a")
                .gateway
                .is_some()
        );
        assert!(
            network_config_for_node(&config, "worker-b")
                .gateway
                .is_none()
        );
    }

    #[test]
    fn legacy_gateway_without_owner_keeps_existing_projection() {
        let config = config(None);
        assert!(
            network_config_for_node(&config, "worker-b")
                .gateway
                .is_some()
        );
    }
}
