//! Periodic reconciliation of controller desired state into the host dataplane.

#[cfg(target_os = "linux")]
pub mod remote;
#[cfg(target_os = "linux")]
pub use remote::{RemoteAgent, RemoteAgentConfig, RemoteAgentError};

use std::{collections::HashMap, fmt, future::Future, sync::Mutex, time::Duration};

use thiserror::Error;
use vnet_controller::{DesiredState, Store, StoreError};
use vnet_core::{Endpoint, NetworkConfig};

pub trait Dataplane: Send + Sync {
    /// Serialize the snapshot read and all operations in one network pass.
    fn with_writer(
        &self,
        _network: &str,
        run: impl FnOnce(&dyn Dataplane) -> Result<(), AgentError>,
    ) -> Result<(), AgentError>
    where
        Self: Sized,
    {
        run(self)
    }
    fn dns_ready(&self, _config: &NetworkConfig) -> bool {
        false
    }
    fn dns_state_ready(&self, _config: &NetworkConfig, _endpoints: &[Endpoint]) -> bool {
        true
    }
    fn gateway_ready(&self, _config: &NetworkConfig, _endpoints: &[Endpoint]) -> bool {
        false
    }
    fn endpoints_ready(&self, _endpoints: &[Endpoint]) -> bool {
        true
    }
    fn endpoint_addresses_ready(&self, _config: &NetworkConfig, _endpoints: &[Endpoint]) -> bool {
        true
    }
    fn endpoint_routes_ready(&self, _config: &NetworkConfig, _endpoints: &[Endpoint]) -> bool {
        true
    }
    /// Stable fingerprint of the firewall and forwarding state installed for
    /// this revision. An inspection failure prevents the state being reported
    /// as applied.
    fn enforcement_fingerprint(&self, _config: &NetworkConfig) -> Result<String, String> {
        Ok(String::new())
    }
    fn reconcile(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<(), String>;
    fn reconcile_with_removals(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        removed: &[Endpoint],
    ) -> Result<(), String> {
        for endpoint in removed {
            self.remove_endpoint(endpoint)?;
        }
        self.reconcile(config, endpoints)
    }
    fn remove_endpoint(&self, endpoint: &Endpoint) -> Result<(), String>;
    fn remove_network(&self, network: &str, endpoints: &[Endpoint]) -> Result<(), String>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDataplane;

impl Dataplane for SystemDataplane {
    fn with_writer(
        &self,
        network: &str,
        run: impl FnOnce(&dyn Dataplane) -> Result<(), AgentError>,
    ) -> Result<(), AgentError> {
        #[cfg(target_os = "linux")]
        {
            let writer = vnet_dataplane::NetworkWriter::acquire(network)?;
            run(&writer)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = network;
            run(self)
        }
    }

    fn reconcile(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<(), String> {
        vnet_dataplane::reconcile(config, endpoints).map_err(|error| error.to_string())
    }

    fn remove_endpoint(&self, endpoint: &Endpoint) -> Result<(), String> {
        vnet_dataplane::remove_endpoint(endpoint).map_err(|error| error.to_string())
    }

    fn remove_network(&self, network: &str, endpoints: &[Endpoint]) -> Result<(), String> {
        vnet_dataplane::remove_network(network, endpoints).map_err(|error| error.to_string())
    }
}

impl Dataplane for vnet_dataplane::NetworkWriter<'_> {
    fn dns_ready(&self, config: &NetworkConfig) -> bool {
        // Full reconciliation quarantines the router and records any persistent failure.
        self.dns_ready(config).unwrap_or(false)
    }
    fn dns_state_ready(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> bool {
        self.dns_state_ready(config, endpoints).unwrap_or(false)
    }
    fn gateway_ready(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> bool {
        self.gateway_ready(config, endpoints).unwrap_or(false)
    }
    fn endpoints_ready(&self, endpoints: &[Endpoint]) -> bool {
        self.endpoints_ready(endpoints).unwrap_or(false)
    }
    fn endpoint_addresses_ready(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> bool {
        self.endpoint_addresses_ready(config, endpoints)
            .unwrap_or(false)
    }
    fn endpoint_routes_ready(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> bool {
        self.endpoint_routes_ready(endpoints).unwrap_or(false)
            && self
                .endpoint_network_routes_ready(config, endpoints)
                .unwrap_or(false)
    }
    fn enforcement_fingerprint(&self, config: &NetworkConfig) -> Result<String, String> {
        self.enforcement_fingerprint(config)
            .map_err(|error| error.to_string())
    }
    fn reconcile(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<(), String> {
        self.reconcile(config, endpoints).map_err(|e| e.to_string())
    }
    fn reconcile_with_removals(
        &self,
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        removed: &[Endpoint],
    ) -> Result<(), String> {
        self.reconcile_with_removals(config, endpoints, removed)
            .map_err(|e| e.to_string())
    }
    fn remove_endpoint(&self, endpoint: &Endpoint) -> Result<(), String> {
        self.remove_endpoint(endpoint).map_err(|e| e.to_string())
    }
    fn remove_network(&self, _network: &str, endpoints: &[Endpoint]) -> Result<(), String> {
        self.remove_network(endpoints).map_err(|e| e.to_string())
    }
}

#[derive(Debug, Error)]
pub enum AgentError {
    #[error(transparent)]
    Writer(#[from] vnet_dataplane::DataplaneError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("reconciliation interval must be greater than zero")]
    ZeroInterval,
}

pub struct Agent<D = SystemDataplane> {
    store: Store,
    dataplane: D,
    interval: Duration,
    applied: Mutex<HashMap<String, i64>>,
    enforcement_fingerprints: Mutex<HashMap<String, String>>,
}

impl<D> fmt::Debug for Agent<D> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Agent")
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl Agent<SystemDataplane> {
    pub fn new(store: Store, interval: Duration) -> Result<Self, AgentError> {
        Self::with_dataplane(store, SystemDataplane, interval)
    }
}

impl<D: Dataplane> Agent<D> {
    pub fn with_dataplane(
        store: Store,
        dataplane: D,
        interval: Duration,
    ) -> Result<Self, AgentError> {
        if interval.is_zero() {
            return Err(AgentError::ZeroInterval);
        }
        Ok(Self {
            store,
            dataplane,
            interval,
            applied: Mutex::new(HashMap::new()),
            enforcement_fingerprints: Mutex::new(HashMap::new()),
        })
    }

    pub fn dataplane(&self) -> &D {
        &self.dataplane
    }

    pub fn reconcile_once(&self) -> Result<(), AgentError> {
        for network in self.store.desired_network_names()? {
            self.reconcile_network(&network)?;
        }
        Ok(())
    }

    fn reconcile_network(&self, network: &str) -> Result<(), AgentError> {
        let result = self.dataplane.with_writer(network, |writer| {
            let Some(desired) = self.store.desired_state(network)? else {
                return Ok(());
            };
            self.reconcile_state(writer, desired)
        });
        if let Err(AgentError::Writer(error)) = result {
            self.store
                .record_writer_failure(network, &error.to_string())?;
            return Ok(());
        }
        result
    }

    fn reconcile_state(
        &self,
        writer: &dyn Dataplane,
        desired: DesiredState,
    ) -> Result<(), AgentError> {
        let network = desired.name().to_owned();
        let revision = desired.revision();
        let previous = self.store.reconciliation_status(&network)?;
        let vm = |ep: &Endpoint| ep.attachment == vnet_core::EndpointAttachment::VmTap;
        let requires_helper = match &desired {
            DesiredState::Present(state) => state
                .endpoints
                .iter()
                .chain(&state.removed_endpoints)
                .any(vm),
            DesiredState::Removed(state) => state.endpoints.iter().any(vm),
        };
        if requires_helper {
            // Only the helper can attest and acknowledge this snapshot. Preserve
            // its successful acknowledgment when the agent observes it later.
            if previous
                .as_ref()
                .is_some_and(|status| status.applied_revision == Some(revision))
            {
                return Ok(());
            }
            return self.record_failure(
                &network,
                revision,
                previous.and_then(|s| s.applied_revision),
                "VM endpoint reconciliation requires the local helper",
            );
        }
        if self
            .applied
            .lock()
            .expect("agent revision mutex poisoned")
            .get(&network)
            == Some(&revision)
            && previous
                .as_ref()
                .is_some_and(|s| s.applied_revision == Some(revision) && s.status != "error")
            && !matches!(&desired, DesiredState::Present(state)
                if !writer.dns_state_ready(&state.config, &state.endpoints))
            && !matches!(&desired, DesiredState::Present(state)
                if state.config.gateway.as_ref().is_some_and(|gateway| gateway.enabled)
                    && !writer.gateway_ready(&state.config, &state.endpoints))
            && !matches!(&desired, DesiredState::Present(state)
                if !writer.endpoints_ready(&state.endpoints))
            && !matches!(&desired, DesiredState::Present(state)
                if !writer.endpoint_addresses_ready(&state.config, &state.endpoints))
            && !matches!(&desired, DesiredState::Present(state)
                if !writer.endpoint_routes_ready(&state.config, &state.endpoints))
            && matches!(&desired, DesiredState::Present(state)
                if self.enforcement_fingerprints.lock().expect("agent enforcement mutex poisoned").get(&network)
                    .zip(writer.enforcement_fingerprint(&state.config).ok().as_ref())
                    .is_some_and(|(previous, current)| previous == current))
        {
            return self.acknowledge(&desired);
        }

        let result = match &desired {
            DesiredState::Present(state) => writer.reconcile_with_removals(
                &state.config,
                &state.endpoints,
                &state.removed_endpoints,
            ),
            DesiredState::Removed(state) => writer.remove_network(&state.name, &state.endpoints),
        };

        match result {
            Ok(()) => {
                let fingerprint = if let DesiredState::Present(state) = &desired {
                    match writer.enforcement_fingerprint(&state.config) {
                        Ok(fingerprint) => Some(fingerprint),
                        Err(error) => {
                            self.applied
                                .lock()
                                .expect("agent revision mutex poisoned")
                                .remove(&network);
                            self.enforcement_fingerprints
                                .lock()
                                .expect("agent enforcement mutex poisoned")
                                .remove(&network);
                            return self.record_failure(
                                &network,
                                revision,
                                previous.and_then(|status| status.applied_revision),
                                &format!("reconciliation succeeded but enforcement inspection failed: {error}"),
                            );
                        }
                    }
                } else {
                    None
                };
                if let Some(fingerprint) = fingerprint {
                    let mut fingerprints = self
                        .enforcement_fingerprints
                        .lock()
                        .expect("agent enforcement mutex poisoned");
                    fingerprints.insert(network.clone(), fingerprint);
                } else {
                    self.enforcement_fingerprints
                        .lock()
                        .expect("agent enforcement mutex poisoned")
                        .remove(&network);
                }
                let status = match desired {
                    DesiredState::Present(_) => "applied",
                    DesiredState::Removed(_) => "removed",
                };
                self.store.record_reconciliation(
                    &network,
                    revision,
                    revision,
                    Some(revision),
                    status,
                    None,
                )?;
                self.applied
                    .lock()
                    .expect("agent revision mutex poisoned")
                    .insert(network.clone(), revision);
                self.acknowledge(&desired)
            }
            Err(error) => self.record_failure(
                &network,
                revision,
                previous.and_then(|status| status.applied_revision),
                &error,
            ),
        }
    }

    fn record_failure(
        &self,
        network: &str,
        revision: i64,
        applied_revision: Option<i64>,
        error: &str,
    ) -> Result<(), AgentError> {
        self.store.record_reconciliation(
            network,
            revision,
            revision,
            applied_revision,
            "error",
            Some(error),
        )?;
        Ok(())
    }

    fn acknowledge(&self, desired: &DesiredState) -> Result<(), AgentError> {
        match desired {
            DesiredState::Present(state) => self
                .store
                .acknowledge_present(&state.name, state.revision)?,
            DesiredState::Removed(state) => self
                .store
                .acknowledge_removed(&state.name, state.revision)?,
        }
        Ok(())
    }

    pub async fn run_until<F>(&self, shutdown: F) -> Result<(), AgentError>
    where
        F: Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        tokio::select! {
            biased;
            _ = &mut shutdown => return Ok(()),
            result = async { self.reconcile_once() } => result?,
        }
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                _ = tokio::time::sleep(self.interval) => self.reconcile_once()?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, str::FromStr, sync::Mutex, time::Duration};

    use ipnet::IpNet;
    use vnet_controller::Store;
    use vnet_core::{EgressRuleSpec, Endpoint, NetworkConfig, NetworkSpec, Protocol, SubnetSpec};

    use super::*;

    #[derive(Default)]
    struct FakeDataplane {
        results: Mutex<VecDeque<Result<(), String>>>,
        endpoint_health: Mutex<VecDeque<bool>>,
        endpoint_address_health: Mutex<VecDeque<bool>>,
        endpoint_route_health: Mutex<VecDeque<bool>>,
        dns_state_health: Mutex<VecDeque<bool>>,
        enforcement_health: Mutex<VecDeque<Option<String>>>,
        calls: Mutex<Vec<String>>,
        seen_endpoints: Mutex<Vec<Vec<String>>>,
        before_lock: Option<std::sync::Arc<std::sync::Barrier>>,
        writer: Mutex<()>,
    }

    impl FakeDataplane {
        fn failing(message: &str) -> Self {
            Self {
                results: Mutex::new(VecDeque::from([Err(message.into())])),
                ..Self::default()
            }
        }

        fn result(&self, call: String) -> Result<(), String> {
            self.calls.lock().unwrap().push(call);
            self.results.lock().unwrap().pop_front().unwrap_or(Ok(()))
        }
    }

    impl Dataplane for FakeDataplane {
        fn with_writer(
            &self,
            _: &str,
            run: impl FnOnce(&dyn Dataplane) -> Result<(), AgentError>,
        ) -> Result<(), AgentError> {
            if let Some(barrier) = &self.before_lock {
                barrier.wait();
            }
            let _writer = self.writer.lock().unwrap();
            run(self)
        }

        fn reconcile(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<(), String> {
            self.seen_endpoints
                .lock()
                .unwrap()
                .push(endpoints.iter().map(|ep| ep.name.clone()).collect());
            self.result(format!("reconcile:{}", config.network.name))
        }

        fn endpoints_ready(&self, _endpoints: &[Endpoint]) -> bool {
            self.endpoint_health
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(true)
        }

        fn enforcement_fingerprint(&self, _config: &NetworkConfig) -> Result<String, String> {
            self.enforcement_health
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Some("healthy".into()))
                .ok_or_else(|| "injected enforcement inspection failure".into())
        }

        fn endpoint_routes_ready(&self, _config: &NetworkConfig, _endpoints: &[Endpoint]) -> bool {
            self.endpoint_route_health
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(true)
        }

        fn endpoint_addresses_ready(
            &self,
            _config: &NetworkConfig,
            _endpoints: &[Endpoint],
        ) -> bool {
            self.endpoint_address_health
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(true)
        }

        fn dns_ready(&self, _config: &NetworkConfig) -> bool {
            true
        }

        fn dns_state_ready(&self, _config: &NetworkConfig, _endpoints: &[Endpoint]) -> bool {
            self.dns_state_health
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(true)
        }

        fn remove_endpoint(&self, endpoint: &Endpoint) -> Result<(), String> {
            self.result(format!("remove-endpoint:{}", endpoint.name))
        }

        fn remove_network(&self, network: &str, _endpoints: &[Endpoint]) -> Result<(), String> {
            self.result(format!("remove-network:{network}"))
        }
    }

    #[test]
    fn local_agent_leaves_vm_snapshots_and_their_tombstones_to_helper() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_vm_endpoint(
                "production",
                "frontend",
                "guest",
                "bccd0000-1000-2000-3000-000000000001",
                "52:54:00:11:22:33",
                None,
            )
            .unwrap();
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane::default(),
            Duration::from_secs(1),
        )
        .unwrap();
        agent.reconcile_once().unwrap();
        assert!(agent.dataplane().calls.lock().unwrap().is_empty());
        store
            .request_endpoint_removal("production", "guest")
            .unwrap();
        agent.reconcile_once().unwrap();
        assert!(agent.dataplane().calls.lock().unwrap().is_empty());
        let Some(DesiredState::Present(state)) = store.desired_state("production").unwrap() else {
            panic!()
        };
        assert_eq!(state.removed_endpoints.len(), 1);
        store.request_network_removal("production").unwrap();
        agent.reconcile_once().unwrap();
        assert!(agent.dataplane().calls.lock().unwrap().is_empty());
        assert!(matches!(
            store.desired_state("production").unwrap(),
            Some(DesiredState::Removed(_))
        ));
    }

    fn config() -> NetworkConfig {
        NetworkConfig {
            network: NetworkSpec {
                name: "production".into(),
                cidr: IpNet::from_str("10.100.0.0/16").unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![SubnetSpec {
                name: "frontend".into(),
                cidr: IpNet::from_str("10.100.1.0/24").unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        }
    }

    #[test]
    fn deletion_between_discovery_and_writer_acquisition_never_reapplies_present() {
        use std::sync::{Arc, Barrier};
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let discovered = Arc::new(Barrier::new(2));
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane {
                before_lock: Some(discovered.clone()),
                ..Default::default()
            },
            Duration::from_secs(1),
        )
        .unwrap();

        std::thread::scope(|scope| {
            let writer = agent.dataplane().writer.lock().unwrap();
            let poll = scope.spawn(|| agent.reconcile_once());
            // The poll discovered Present. The CLI holds the shared writer
            // until it persists the tombstone and finishes kernel teardown.
            discovered.wait();
            let removed = store.request_network_removal("production").unwrap();
            agent
                .dataplane()
                .remove_network(&removed.name, &removed.endpoints)
                .unwrap();
            drop(writer);
            poll.join().unwrap().unwrap();
        });
        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["remove-network:production", "remove-network:production"]
        );
        assert!(store.desired_state("production").unwrap().is_none());
        assert_eq!(
            store
                .reconciliation_status("production")
                .unwrap()
                .unwrap()
                .status,
            "removed"
        );
    }

    #[test]
    fn endpoint_deleted_while_poll_waits_for_writer_is_not_recreated() {
        use std::sync::{Arc, Barrier};
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint("production", "frontend", "worker")
            .unwrap();
        let discovered = Arc::new(Barrier::new(2));
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane {
                before_lock: Some(discovered.clone()),
                ..Default::default()
            },
            Duration::from_secs(1),
        )
        .unwrap();
        std::thread::scope(|scope| {
            let writer = agent.dataplane().writer.lock().unwrap();
            let poll = scope.spawn(|| agent.reconcile_once());
            discovered.wait();
            let endpoint = store
                .request_endpoint_removal("production", "worker")
                .unwrap();
            agent.dataplane().remove_endpoint(&endpoint).unwrap();
            let state = store.desired_state("production").unwrap().unwrap();
            store
                .acknowledge_present("production", state.revision())
                .unwrap();
            drop(writer);
            poll.join().unwrap().unwrap();
        });
        assert_eq!(
            *agent.dataplane().seen_endpoints.lock().unwrap(),
            [Vec::<String>::new()]
        );
    }

    #[test]
    fn recreated_network_at_same_revision_is_applied() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane::default(),
            Duration::from_secs(1),
        )
        .unwrap();
        agent.reconcile_once().unwrap();
        let removed = store.request_network_removal("production").unwrap();
        store
            .acknowledge_removed("production", removed.revision)
            .unwrap();
        store.apply(&config()).unwrap();
        assert!(store.reconciliation_status("production").unwrap().is_none());
        agent.reconcile_once().unwrap();
        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["reconcile:production", "reconcile:production"]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root, iproute2 and nftables"]
    fn agent_waiting_for_linux_writer_does_not_recreate_deleted_router() {
        use std::{path::Path, sync::mpsc};
        use vnet_dataplane::{NetworkWriter, router_namespace_name};
        let store = Store::in_memory().unwrap();
        let mut config = config();
        config.network.name = format!("agent-race-{}", std::process::id());
        let network = &config.network.name;
        store.apply(&config).unwrap();
        struct Cleanup<'a>(&'a str);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let _ = vnet_dataplane::remove_network(self.0, &[]);
            }
        }
        let _cleanup = Cleanup(network);
        let writer = NetworkWriter::acquire(network).unwrap();
        writer.reconcile(&config, &[]).unwrap();
        let path = Path::new("/run/netns").join(router_namespace_name(network));
        assert!(path.exists());
        let agent = Agent::new(store.clone(), Duration::from_secs(1)).unwrap();
        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::sync_channel(0);
            let store = &store;
            let poll = scope.spawn(move || {
                let names = store.desired_network_names().unwrap();
                tx.send(()).unwrap();
                for name in names {
                    agent.reconcile_network(&name).unwrap();
                }
            });
            rx.recv().unwrap();
            let removed = store.request_network_removal(network).unwrap();
            writer.remove_network(&removed.endpoints).unwrap();
            store
                .record_reconciliation(
                    network,
                    removed.revision,
                    removed.revision,
                    Some(removed.revision),
                    "removed",
                    None,
                )
                .unwrap();
            store
                .acknowledge_removed(network, removed.revision)
                .unwrap();
            drop(writer);
            poll.join().unwrap();
        });
        assert!(!path.exists());
        assert!(store.desired_state(network).unwrap().is_none());
        assert_eq!(
            store
                .reconciliation_status(network)
                .unwrap()
                .unwrap()
                .status,
            "removed"
        );
    }

    #[test]
    fn same_revision_cli_failure_retries_a_cached_agent_application() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane::default(),
            Duration::from_secs(1),
        )
        .unwrap();
        agent.reconcile_once().unwrap();
        store
            .record_reconciliation(
                "production",
                1,
                1,
                Some(1),
                "error",
                Some("DNS update failed"),
            )
            .unwrap();
        agent.reconcile_once().unwrap();
        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["reconcile:production", "reconcile:production"]
        );
        assert_eq!(
            store
                .reconciliation_status("production")
                .unwrap()
                .unwrap()
                .status,
            "applied"
        );
    }

    #[test]
    fn successful_revision_is_recorded_and_not_reapplied() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane::default(),
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();

        assert_eq!(agent.dataplane().calls.lock().unwrap().len(), 1);
        let status = store.reconciliation_status("production").unwrap().unwrap();
        assert_eq!(status.observed_revision, 1);
        assert_eq!(status.applied_revision, Some(1));
        assert_eq!(status.status, "applied");
        assert_eq!(status.error, None);
    }

    #[test]
    fn same_revision_gateway_drift_forces_reconciliation() {
        let store = Store::in_memory().unwrap();
        let mut desired = config();
        desired.gateway = Some(vnet_core::GatewaySpec {
            enabled: true,
            node_identity: None,
            nat: true,
            uplink_interface: Some("uplink0".into()),
            ingress: vec![],
            egress: vec![EgressRuleSpec {
                name: "web-egress".into(),
                source: "frontend".into(),
                destination: IpNet::from_str("0.0.0.0/0").unwrap(),
                protocol: Protocol::Tcp,
                ports: vec![443],
            }],
        });
        store.apply(&desired).unwrap();
        let agent =
            Agent::with_dataplane(store, FakeDataplane::default(), Duration::from_secs(1)).unwrap();

        agent.reconcile_once().unwrap();
        // The fake gateway inspector reports not ready, like a removed uplink
        // or missing endpoint default route. Same revision must be repaired.
        agent.reconcile_once().unwrap();

        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["reconcile:production", "reconcile:production"]
        );
    }

    #[test]
    fn same_revision_endpoint_link_drift_forces_reconciliation() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        let agent = Agent::with_dataplane(
            store,
            FakeDataplane {
                endpoint_health: Mutex::new(VecDeque::from([true, false])),
                ..FakeDataplane::default()
            },
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();

        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["reconcile:production", "reconcile:production"]
        );
    }

    #[test]
    fn same_revision_enforcement_drift_forces_reconciliation() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane(
            store,
            FakeDataplane {
                enforcement_health: Mutex::new(VecDeque::from([
                    Some("healthy".into()),
                    Some("tampered".into()),
                    Some("healthy".into()),
                    Some("healthy".into()),
                ])),
                ..FakeDataplane::default()
            },
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();

        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["reconcile:production", "reconcile:production"]
        );
    }

    #[test]
    fn enforcement_inspection_failure_does_not_report_revision_applied() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane {
                enforcement_health: Mutex::new(VecDeque::from([None])),
                ..FakeDataplane::default()
            },
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();

        let status = store.reconciliation_status("production").unwrap().unwrap();
        assert_eq!(status.status, "error");
        assert_eq!(status.applied_revision, None);
        assert!(
            status
                .error
                .unwrap()
                .contains("enforcement inspection failed")
        );
    }

    #[test]
    fn same_revision_endpoint_address_drift_forces_reconciliation() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        let agent = Agent::with_dataplane(
            store,
            FakeDataplane {
                endpoint_address_health: Mutex::new(VecDeque::from([false, true])),
                ..FakeDataplane::default()
            },
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();

        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["reconcile:production", "reconcile:production"]
        );
    }

    #[test]
    fn same_revision_endpoint_network_route_drift_forces_reconciliation() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        let agent = Agent::with_dataplane(
            store,
            FakeDataplane {
                endpoint_route_health: Mutex::new(VecDeque::from([false, true])),
                ..FakeDataplane::default()
            },
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();

        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["reconcile:production", "reconcile:production"]
        );
    }

    #[test]
    fn same_revision_dns_resolver_drift_forces_reconciliation() {
        let store = Store::in_memory().unwrap();
        let mut desired = config();
        desired.dns = Some(vnet_core::DnsSpec {
            enabled: true,
            domain: "example.test".into(),
            forwarding: Vec::new(),
        });
        store.apply(&desired).unwrap();
        store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        let agent = Agent::with_dataplane(
            store,
            FakeDataplane {
                dns_state_health: Mutex::new(VecDeque::from([true, false])),
                ..FakeDataplane::default()
            },
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();

        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            ["reconcile:production", "reconcile:production"]
        );
    }

    #[test]
    fn a_new_agent_reapplies_persisted_state_after_restart() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let first = Agent::with_dataplane(
            store.clone(),
            FakeDataplane::default(),
            Duration::from_secs(1),
        )
        .unwrap();
        first.reconcile_once().unwrap();

        let restarted =
            Agent::with_dataplane(store, FakeDataplane::default(), Duration::from_secs(1)).unwrap();
        restarted.reconcile_once().unwrap();

        assert_eq!(restarted.dataplane().calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn failed_revision_records_error_and_is_retried() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane::failing("unsupported platform"),
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        let failed = store.reconciliation_status("production").unwrap().unwrap();
        assert_eq!(failed.applied_revision, None);
        assert_eq!(failed.status, "error");
        assert_eq!(failed.error.as_deref(), Some("unsupported platform"));

        agent.reconcile_once().unwrap();
        assert_eq!(agent.dataplane().calls.lock().unwrap().len(), 2);
        assert_eq!(
            store
                .reconciliation_status("production")
                .unwrap()
                .unwrap()
                .applied_revision,
            Some(1)
        );
    }

    #[test]
    fn endpoint_and_network_tombstones_are_applied_once() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        store.remove_endpoint("production", "web").unwrap();
        let agent = Agent::with_dataplane(
            store.clone(),
            FakeDataplane::default(),
            Duration::from_secs(1),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        store.remove_network("production").unwrap();
        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();

        assert_eq!(
            *agent.dataplane().calls.lock().unwrap(),
            vec![
                "remove-endpoint:web",
                "reconcile:production",
                "remove-network:production"
            ]
        );
        assert!(store.desired_states().unwrap().is_empty());
    }

    #[tokio::test]
    async fn shutdown_before_start_is_idempotent() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent =
            Agent::with_dataplane(store, FakeDataplane::default(), Duration::from_millis(1))
                .unwrap();

        agent.run_until(std::future::ready(())).await.unwrap();
        agent.run_until(std::future::ready(())).await.unwrap();

        assert!(agent.dataplane().calls.lock().unwrap().is_empty());
    }

    #[test]
    fn zero_reconciliation_interval_is_rejected() {
        let error = Agent::with_dataplane(
            Store::in_memory().unwrap(),
            FakeDataplane::default(),
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(matches!(error, AgentError::ZeroInterval));
    }
}
