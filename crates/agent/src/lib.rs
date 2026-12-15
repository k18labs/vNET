//! Periodic reconciliation of controller desired state into the host dataplane.

#[cfg(target_os = "linux")]
mod decision_export;
#[cfg(target_os = "linux")]
pub mod remote;
#[cfg(target_os = "linux")]
pub use remote::{RemoteAgent, RemoteAgentConfig, RemoteAgentError};

use std::{collections::HashMap, fmt, future::Future, sync::Mutex, time::Duration};

use thiserror::Error;
use vnet_controller::{DesiredState, Store, StoreError};
use vnet_core::{Endpoint, NetworkConfig};
use vnet_decision_audit::{CollectorConfig, CollectorStatus, DecisionStore};

pub trait DecisionCollectorHandle: Send {
    fn status(&self) -> CollectorStatus;
    fn is_running(&self) -> bool;
    fn is_ready_for(&self, generation: u64, fingerprint: &str) -> bool;
    fn update_context(&self, generation: u64, fingerprint: String) -> Result<(), String>;
    fn request_stop(&self);
    fn stop_and_join(&mut self);
}

#[derive(Clone)]
pub struct DecisionAuditConfig {
    pub store: DecisionStore,
    pub group: u16,
    pub host_id: String,
}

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
    fn update_decision_capture(
        &self,
        _state: &vnet_controller::PresentState,
        _capture: vnet_dataplane::DecisionCaptureConfig,
        _expected: (&str, (u64, u64)),
    ) -> Result<(), String> {
        Err("decision capture requires Linux networking support".into())
    }
    fn clear_decision_capture(&self) -> Result<(), String> {
        Err("decision capture requires Linux networking support".into())
    }
    /// Inspect the local router without creating a namespace or lease guard.
    fn existing_decision_capture_namespace_identity(&self) -> Result<Option<(u64, u64)>, String> {
        Err("decision capture requires Linux networking support".into())
    }
    fn start_decision_collector(
        &self,
        _store: DecisionStore,
        _config: CollectorConfig,
    ) -> Result<Box<dyn DecisionCollectorHandle>, String> {
        Err("decision capture requires Linux networking support".into())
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
    fn update_decision_capture(
        &self,
        state: &vnet_controller::PresentState,
        capture: vnet_dataplane::DecisionCaptureConfig,
        expected: (&str, (u64, u64)),
    ) -> Result<(), String> {
        self.update_decision_capture(
            &state.config,
            &state.endpoints,
            &state.endpoints,
            &[],
            Some(capture),
            expected,
        )
        .map_err(|error| error.to_string())
    }
    fn clear_decision_capture(&self) -> Result<(), String> {
        self.clear_decision_capture()
            .map_err(|error| error.to_string())
    }
    fn existing_decision_capture_namespace_identity(&self) -> Result<Option<(u64, u64)>, String> {
        self.existing_decision_capture_namespace_identity()
            .map_err(|error| error.to_string())
    }
    fn start_decision_collector(
        &self,
        store: DecisionStore,
        config: CollectorConfig,
    ) -> Result<Box<dyn DecisionCollectorHandle>, String> {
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
                fn update_context(
                    &self,
                    generation: u64,
                    fingerprint: String,
                ) -> Result<(), String> {
                    self.0
                        .update_context(generation, fingerprint)
                        .map_err(|error| error.to_string())
                }
                fn is_ready_for(&self, generation: u64, fingerprint: &str) -> bool {
                    self.0.is_ready_for(generation, fingerprint)
                }
                fn request_stop(&self) {
                    self.0.request_stop();
                }
                fn stop_and_join(&mut self) {
                    self.0.stop_and_join();
                }
            }
            let namespace = vnet_dataplane::router_namespace_name(&config.network_id);
            let collector =
                vnet_decision_audit::AsyncDecisionCollector::start_in_network_namespace(
                    &namespace, store, config,
                )
                .map_err(|error| error.to_string())?;
            Ok(Box::new(Handle(collector)))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (store, config);
            Err("decision capture requires Linux networking support".into())
        }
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
    #[error("NFLOG group must be in the range 1..=32")]
    InvalidDecisionAuditGroup,
    #[error("decision audit generation must be a positive desired-state revision")]
    InvalidDecisionAuditGeneration,
    #[error("decision audit is available on Linux only")]
    DecisionAuditUnsupported,
}

struct ActiveDecisionCollector {
    identity: (u64, u64),
    generation: u64,
    fingerprint: String,
    collector: Option<Box<dyn DecisionCollectorHandle>>,
}

#[derive(Clone, PartialEq)]
struct AppliedEnforcement {
    fingerprint: String,
    capture_identity: Option<(u64, u64)>,
}

pub struct Agent<D = SystemDataplane> {
    store: Store,
    dataplane: D,
    interval: Duration,
    applied: Mutex<HashMap<String, i64>>,
    applied_enforcement: Mutex<HashMap<String, AppliedEnforcement>>,
    decision_audit: Option<DecisionAuditConfig>,
    decision_collectors: Mutex<HashMap<String, ActiveDecisionCollector>>,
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

    /// Enable first-flow decision tags on local router firewalls. Capture is
    /// disabled by default; the group is host-local and must match its reader.
    pub fn with_decision_audit(
        store: Store,
        interval: Duration,
        config: DecisionAuditConfig,
    ) -> Result<Self, AgentError> {
        Self::with_dataplane_and_decision_audit(store, SystemDataplane, interval, Some(config))
    }
}

impl<D: Dataplane> Agent<D> {
    pub fn with_dataplane(
        store: Store,
        dataplane: D,
        interval: Duration,
    ) -> Result<Self, AgentError> {
        Self::with_dataplane_and_decision_audit(store, dataplane, interval, None)
    }

    pub fn with_dataplane_and_decision_audit(
        store: Store,
        dataplane: D,
        interval: Duration,
        decision_audit: Option<DecisionAuditConfig>,
    ) -> Result<Self, AgentError> {
        if interval.is_zero() {
            return Err(AgentError::ZeroInterval);
        }
        if decision_audit
            .as_ref()
            .is_some_and(|config| !(1..=32).contains(&config.group))
        {
            return Err(AgentError::InvalidDecisionAuditGroup);
        }
        #[cfg(not(target_os = "linux"))]
        if decision_audit.is_some() {
            return Err(AgentError::DecisionAuditUnsupported);
        }
        Ok(Self {
            store,
            dataplane,
            interval,
            applied: Mutex::new(HashMap::new()),
            applied_enforcement: Mutex::new(HashMap::new()),
            decision_audit,
            decision_collectors: Mutex::new(HashMap::new()),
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
            && let DesiredState::Present(state) = &desired
            && let Ok(current) = self.inspect_enforcement(writer, state)
            && self
                .applied_enforcement
                .lock()
                .expect("agent enforcement mutex poisoned")
                .get(&network)
                == Some(&current)
        {
            if let Err(error) = self.maintain_decision_capture(writer, state, &current) {
                return self.record_failure(
                    &network,
                    revision,
                    previous.and_then(|s| s.applied_revision),
                    &error,
                );
            }
            return self.acknowledge(&desired);
        }

        let result = match &desired {
            DesiredState::Present(state) => writer.reconcile_with_removals(
                &state.config,
                &state.endpoints,
                &state.removed_endpoints,
            ),
            DesiredState::Removed(state) => {
                let result = writer.remove_network(&state.name, &state.endpoints);
                if result.is_ok() {
                    self.stop_decision_collector(&state.name);
                }
                result
            }
        };

        match result {
            Ok(()) => {
                let enforcement = if let DesiredState::Present(state) = &desired {
                    match self.inspect_enforcement(writer, state).and_then(|current| {
                        self.maintain_decision_capture(writer, state, &current)?;
                        Ok(current)
                    }) {
                        Ok(current) => Some(current),
                        Err(error) => {
                            self.applied
                                .lock()
                                .expect("agent revision mutex poisoned")
                                .remove(&network);
                            self.applied_enforcement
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
                if let Some(current) = enforcement {
                    self.applied_enforcement
                        .lock()
                        .expect("agent enforcement mutex poisoned")
                        .insert(network.clone(), current);
                } else {
                    self.applied_enforcement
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

    fn inspect_enforcement(
        &self,
        writer: &dyn Dataplane,
        state: &vnet_controller::PresentState,
    ) -> Result<AppliedEnforcement, String> {
        let fingerprint = writer.enforcement_fingerprint(&state.config)?;
        let capture_identity = if self.decision_audit.is_some() {
            Some(
                writer
                    .existing_decision_capture_namespace_identity()?
                    .ok_or("local router namespace is missing")?,
            )
        } else {
            None
        };
        Ok(AppliedEnforcement {
            fingerprint,
            capture_identity,
        })
    }

    fn maintain_decision_capture(
        &self,
        writer: &dyn Dataplane,
        state: &vnet_controller::PresentState,
        current: &AppliedEnforcement,
    ) -> Result<(), String> {
        let (Some(audit), Some(identity)) = (&self.decision_audit, current.capture_identity) else {
            return Ok(());
        };
        let generation = u64::try_from(state.revision)
            .ok()
            .filter(|r| *r > 0)
            .ok_or_else(|| AgentError::InvalidDecisionAuditGeneration.to_string())?;
        let mut collectors = self
            .decision_collectors
            .lock()
            .expect("decision collector map mutex poisoned");
        let fingerprint = &current.fingerprint;
        let identity_changed = collectors
            .get(&state.name)
            .is_some_and(|entry| entry.identity != identity);
        if identity_changed {
            let entry = collectors.get_mut(&state.name).expect("identity checked");
            if let Some(collector) = entry.collector.as_ref() {
                collector.request_stop();
                if !matches!(
                    collector.status(),
                    CollectorStatus::Stopped | CollectorStatus::Failed(_)
                ) {
                    return Ok(());
                }
            }
            collectors.remove(&state.name);
        }
        if collectors.get(&state.name).is_some_and(|entry| {
            entry.collector.as_ref().is_some_and(|collector| {
                matches!(
                    collector.status(),
                    CollectorStatus::Stopped | CollectorStatus::Failed(_)
                )
            })
        }) {
            collectors.remove(&state.name);
        }
        let active =
            collectors
                .entry(state.name.clone())
                .or_insert_with(|| ActiveDecisionCollector {
                    identity,
                    generation,
                    fingerprint: fingerprint.clone(),
                    collector: None,
                });
        let context_changed = active.generation != generation || &active.fingerprint != fingerprint;
        active.identity = identity;
        active.generation = generation;
        active.fingerprint = fingerprint.clone();
        let result = (|| -> Result<(), String> {
            if let Some(collector) = &active.collector {
                match collector.status() {
                    CollectorStatus::Stopping => return Ok(()),
                    CollectorStatus::Failed(_) | CollectorStatus::Stopped => return Ok(()),
                    CollectorStatus::Starting | CollectorStatus::Running => {
                        if context_changed {
                            collector.update_context(generation, fingerprint.clone())?;
                        }
                    }
                }
            } else {
                let config = CollectorConfig {
                    group: audit.group,
                    host_id: audit.host_id.clone(),
                    network_id: state.name.clone(),
                    applied_revision: generation,
                    enforcement_fingerprint: fingerprint.clone(),
                    ..CollectorConfig::default()
                };
                let collector = writer.start_decision_collector(audit.store.clone(), config)?;
                active.collector = Some(collector);
            }
            if !active
                .collector
                .as_ref()
                .is_some_and(|collector| collector.is_ready_for(generation, fingerprint))
            {
                return Ok(());
            }
            writer.update_decision_capture(
                state,
                vnet_dataplane::DecisionCaptureConfig {
                    group: audit.group,
                    generation,
                },
                (fingerprint, identity),
            )
        })();
        if let Err(error) = result {
            eprintln!(
                "vnet-agent: decision capture unavailable for {} revision {generation}: {error}",
                state.name
            );
            if let Some(collector) = active.collector.as_ref() {
                collector.request_stop();
            }
            // Keep the handle until its worker reaches a terminal state. A
            // renewal can retry immediately after an observer update failure;
            // dropping a still-stopping handle here could start a second
            // NFLOG owner for the same group before the first one exits.
            if self.inspect_enforcement(writer, state)? != *current {
                return Err("local enforcement changed during decision capture repair".into());
            }
        }
        Ok(())
    }

    fn stop_decision_collector(&self, network: &str) {
        if let Some(mut active) = self
            .decision_collectors
            .lock()
            .expect("decision collector map mutex poisoned")
            .remove(network)
            && let Some(collector) = active.collector.take()
        {
            collector.request_stop();
        }
    }

    fn shutdown_decision_audit(&self) -> Result<(), String> {
        let networks = self
            .decision_collectors
            .lock()
            .expect("decision collector map mutex poisoned")
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        for network in networks {
            let result = self.dataplane.with_writer(&network, |writer| {
                writer.clear_decision_capture().map_err(|error| {
                    AgentError::Writer(vnet_dataplane::DataplaneError::Authority(error))
                })
            });
            result.map_err(|error| error.to_string())?;
            let collector = self
                .decision_collectors
                .lock()
                .expect("decision collector map mutex poisoned")
                .remove(&network);
            if let Some(mut collector) = collector.and_then(|mut active| active.collector.take()) {
                collector.stop_and_join();
            }
        }
        Ok(())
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
            _ = &mut shutdown => {
                self.shutdown_until_safe().await;
                return Ok(())
            },
            result = async { self.reconcile_once() } => result?,
        }
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => {
                    self.shutdown_until_safe().await;
                    return Ok(())
                },
                _ = tokio::time::sleep(self.interval) => self.reconcile_once()?,
            }
        }
    }

    async fn shutdown_until_safe(&self) {
        while self.shutdown_decision_audit().is_err() {
            tokio::time::sleep(Duration::from_secs(1)).await;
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
        calls: std::sync::Arc<Mutex<Vec<String>>>,
        seen_endpoints: Mutex<Vec<Vec<String>>>,
        decision_captures: Mutex<Vec<(u16, u64)>>,
        installed_decision_capture: Mutex<Option<(u16, u64)>>,
        collector_starts: Mutex<usize>,
        listener_failure: Mutex<bool>,
        observer_failure: Mutex<bool>,
        context_failure: std::sync::Arc<Mutex<bool>>,
        decision_contexts: std::sync::Arc<Mutex<Vec<(u64, String)>>>,
        namespace_identity: Mutex<Option<(u64, u64)>>,
        before_lock: Option<std::sync::Arc<std::sync::Barrier>>,
        writer: Mutex<()>,
    }

    struct FakeCollector {
        calls: std::sync::Arc<Mutex<Vec<String>>>,
        context_failure: std::sync::Arc<Mutex<bool>>,
        running: std::sync::Arc<std::sync::atomic::AtomicBool>,
        contexts: std::sync::Arc<Mutex<Vec<(u64, String)>>>,
    }

    impl DecisionCollectorHandle for FakeCollector {
        fn status(&self) -> CollectorStatus {
            if self.is_running() {
                CollectorStatus::Running
            } else {
                CollectorStatus::Stopped
            }
        }
        fn is_running(&self) -> bool {
            self.running.load(std::sync::atomic::Ordering::Acquire)
        }
        fn is_ready_for(&self, generation: u64, fingerprint: &str) -> bool {
            self.is_running()
                && self
                    .contexts
                    .lock()
                    .unwrap()
                    .last()
                    .is_some_and(|(g, f)| *g == generation && f == fingerprint)
        }
        fn update_context(&self, generation: u64, fingerprint: String) -> Result<(), String> {
            if *self.context_failure.lock().unwrap() {
                return Err("context update unavailable".into());
            }
            self.contexts
                .lock()
                .unwrap()
                .push((generation, fingerprint));
            Ok(())
        }
        fn request_stop(&self) {
            self.calls.lock().unwrap().push("stop-collector".into());
            self.running
                .store(false, std::sync::atomic::Ordering::Release);
        }
        fn stop_and_join(&mut self) {
            self.request_stop();
        }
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
            self.result(format!("reconcile:{}", config.network.name))?;
            *self.installed_decision_capture.lock().unwrap() = None;
            self.namespace_identity
                .lock()
                .unwrap()
                .get_or_insert((2, 2));
            Ok(())
        }

        fn update_decision_capture(
            &self,
            _state: &vnet_controller::PresentState,
            capture: vnet_dataplane::DecisionCaptureConfig,
            _expected: (&str, (u64, u64)),
        ) -> Result<(), String> {
            if *self.observer_failure.lock().unwrap() {
                return Err("observer unavailable".into());
            }
            let mut installed = self.installed_decision_capture.lock().unwrap();
            let settings = (capture.group, capture.generation);
            if *installed != Some(settings) {
                self.decision_captures.lock().unwrap().push(settings);
                self.calls.lock().unwrap().push("install-observers".into());
                *installed = Some(settings);
            }
            Ok(())
        }

        fn clear_decision_capture(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("clear-observers".into());
            *self.installed_decision_capture.lock().unwrap() = None;
            Ok(())
        }

        fn existing_decision_capture_namespace_identity(
            &self,
        ) -> Result<Option<(u64, u64)>, String> {
            self.calls
                .lock()
                .unwrap()
                .push("inspect-existing-namespace".into());
            Ok(*self.namespace_identity.lock().unwrap())
        }

        fn start_decision_collector(
            &self,
            _store: DecisionStore,
            config: CollectorConfig,
        ) -> Result<Box<dyn DecisionCollectorHandle>, String> {
            *self.collector_starts.lock().unwrap() += 1;
            if *self.listener_failure.lock().unwrap() {
                return Err("NFLOG group unavailable".into());
            }
            self.decision_contexts
                .lock()
                .unwrap()
                .push((config.applied_revision, config.enforcement_fingerprint));
            Ok(Box::new(FakeCollector {
                calls: self.calls.clone(),
                context_failure: self.context_failure.clone(),
                running: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                contexts: self.decision_contexts.clone(),
            }))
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
    fn decision_audit_is_disabled_by_default() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent =
            Agent::with_dataplane(store, FakeDataplane::default(), Duration::from_secs(1)).unwrap();

        agent.reconcile_once().unwrap();

        assert!(
            agent
                .dataplane()
                .decision_captures
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn decision_audit_uses_the_local_router_created_by_ordinary_reconciliation() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let revision = store
            .desired_state("production")
            .unwrap()
            .unwrap()
            .revision();
        let dataplane = FakeDataplane::default();
        let agent = Agent::with_dataplane_and_decision_audit(
            store,
            dataplane,
            Duration::from_secs(1),
            Some(DecisionAuditConfig {
                store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                group: 7,
                host_id: "test-host".into(),
            }),
        )
        .unwrap();

        agent.reconcile_once().unwrap();

        assert_eq!(
            agent.dataplane().calls.lock().unwrap().as_slice(),
            [
                "reconcile:production",
                "inspect-existing-namespace",
                "install-observers"
            ]
        );
        assert_eq!(
            agent
                .dataplane()
                .decision_captures
                .lock()
                .unwrap()
                .as_slice(),
            &[(7, u64::try_from(revision).unwrap())]
        );
    }

    #[test]
    fn decision_audit_updates_generation_and_restarts_after_namespace_recreation() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let dataplane = FakeDataplane {
            namespace_identity: Mutex::new(Some((1, 1))),
            ..Default::default()
        };
        let agent = Agent::with_dataplane_and_decision_audit(
            store.clone(),
            dataplane,
            Duration::from_secs(1),
            Some(DecisionAuditConfig {
                store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                group: 7,
                host_id: "test-host".into(),
            }),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        let mut changed = config();
        changed.subnets[0].cidr = IpNet::from_str("10.100.2.0/24").unwrap();
        store.apply(&changed).unwrap();
        let second_generation = u64::try_from(
            store
                .desired_state("production")
                .unwrap()
                .unwrap()
                .revision(),
        )
        .unwrap();
        agent.reconcile_once().unwrap();

        agent.dataplane().calls.lock().unwrap().clear();
        *agent.dataplane().namespace_identity.lock().unwrap() = None;
        agent.reconcile_once().unwrap();

        assert_eq!(
            agent.dataplane().calls.lock().unwrap().as_slice(),
            [
                "inspect-existing-namespace",
                "reconcile:production",
                "inspect-existing-namespace",
                "stop-collector",
                "install-observers"
            ]
        );
        assert_eq!(agent.dataplane().decision_captures.lock().unwrap().len(), 3);
        let contexts = agent.dataplane().decision_contexts.lock().unwrap();
        assert_eq!(contexts[1].0, second_generation);
        // A recreated router namespace gets a fresh ready listener even when
        // the desired policy generation has not changed.
        assert_eq!(contexts.len(), 3);
        assert!(
            agent
                .decision_collectors
                .lock()
                .unwrap()
                .get("production")
                .is_some_and(|collector| collector.identity == (2, 2))
        );
    }

    #[test]
    fn decision_audit_repairs_helper_replaced_capture_rules_on_same_revision() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let dataplane = FakeDataplane::default();
        let agent = Agent::with_dataplane_and_decision_audit(
            store,
            dataplane,
            Duration::from_secs(1),
            Some(DecisionAuditConfig {
                store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                group: 7,
                host_id: "test-host".into(),
            }),
        )
        .unwrap();

        agent.reconcile_once().unwrap();
        agent.reconcile_once().unwrap();
        assert_eq!(agent.dataplane().decision_captures.lock().unwrap().len(), 1);
        assert_eq!(*agent.dataplane().collector_starts.lock().unwrap(), 1);

        // Model a helper endpoint operation replacing the forward chain while
        // leaving desired state and the enforcement fingerprint unchanged.
        *agent.dataplane().installed_decision_capture.lock().unwrap() = None;
        agent.reconcile_once().unwrap();

        assert_eq!(agent.dataplane().decision_captures.lock().unwrap().len(), 2);
        assert_eq!(*agent.dataplane().collector_starts.lock().unwrap(), 1);
        assert_eq!(
            *agent.dataplane().installed_decision_capture.lock().unwrap(),
            Some((7, 1))
        );
    }

    #[test]
    fn decision_audit_recovers_listener_and_observer_without_reapplying_policy() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane_and_decision_audit(
            store.clone(),
            FakeDataplane::default(),
            Duration::from_secs(1),
            Some(DecisionAuditConfig {
                store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                group: 7,
                host_id: "test-host".into(),
            }),
        )
        .unwrap();
        let dp = agent.dataplane();
        *dp.listener_failure.lock().unwrap() = true;
        agent.reconcile_once().unwrap();
        assert_eq!(
            store
                .reconciliation_status("production")
                .unwrap()
                .unwrap()
                .status,
            "applied"
        );
        assert!(dp.decision_captures.lock().unwrap().is_empty());
        *dp.listener_failure.lock().unwrap() = false;
        *dp.observer_failure.lock().unwrap() = true;
        agent.reconcile_once().unwrap();
        assert_eq!(
            store
                .reconciliation_status("production")
                .unwrap()
                .unwrap()
                .status,
            "applied"
        );
        assert!(
            agent
                .decision_collectors
                .lock()
                .unwrap()
                .get("production")
                .is_some_and(|active| active.collector.is_some())
        );
        *dp.observer_failure.lock().unwrap() = false;
        agent.reconcile_once().unwrap();
        assert_eq!(*dp.installed_decision_capture.lock().unwrap(), Some((7, 1)));
        assert_eq!(*dp.collector_starts.lock().unwrap(), 3);
        assert_eq!(
            dp.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| *call == "reconcile:production")
                .count(),
            1
        );

        // A changed policy must still be acknowledged if the old listener
        // cannot accept its new attribution context.
        let mut updated = config();
        updated.subnets[0].cidr = "10.100.2.0/24".parse().unwrap();
        store.apply(&updated).unwrap();
        *dp.context_failure.lock().unwrap() = true;
        agent.reconcile_once().unwrap();
        let status = store.reconciliation_status("production").unwrap().unwrap();
        assert_eq!(status.status, "applied");
        assert_eq!(status.applied_revision, Some(2));
        assert!(dp.installed_decision_capture.lock().unwrap().is_none());
        agent.reconcile_once().unwrap();
        assert_eq!(*dp.installed_decision_capture.lock().unwrap(), Some((7, 2)));

        // If an observer repair fails, the last installed rules may still be
        // present. Shutdown clears them even after discarding the listener.
        *dp.observer_failure.lock().unwrap() = true;
        agent.reconcile_once().unwrap();
        dp.calls.lock().unwrap().clear();
        agent.shutdown_decision_audit().unwrap();
        assert_eq!(
            dp.calls.lock().unwrap().as_slice(),
            ["clear-observers", "stop-collector"]
        );
        assert!(dp.installed_decision_capture.lock().unwrap().is_none());
    }

    #[test]
    fn decision_audit_rejects_enforcement_drift_during_observer_failure() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane_and_decision_audit(
            store.clone(),
            FakeDataplane {
                enforcement_health: Mutex::new(VecDeque::from([
                    Some("baseline".into()),
                    Some("changed".into()),
                ])),
                observer_failure: Mutex::new(true),
                ..Default::default()
            },
            Duration::from_secs(1),
            Some(DecisionAuditConfig {
                store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                group: 7,
                host_id: "test-host".into(),
            }),
        )
        .unwrap();
        agent.reconcile_once().unwrap();
        let status = store.reconciliation_status("production").unwrap().unwrap();
        assert_eq!(status.status, "error");
        assert_eq!(status.applied_revision, None);
    }

    #[test]
    fn orderly_audit_shutdown_removes_capture_rules_before_stopping_listener() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let agent = Agent::with_dataplane_and_decision_audit(
            store,
            FakeDataplane::default(),
            Duration::from_secs(1),
            Some(DecisionAuditConfig {
                store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                group: 7,
                host_id: "test-host".into(),
            }),
        )
        .unwrap();
        agent.reconcile_once().unwrap();

        agent.dataplane().calls.lock().unwrap().clear();
        agent.shutdown_decision_audit().unwrap();
        assert_eq!(
            agent.dataplane().calls.lock().unwrap().as_slice(),
            ["clear-observers", "stop-collector"]
        );

        assert!(agent.decision_collectors.lock().unwrap().is_empty());
    }

    #[test]
    fn decision_audit_rejects_invalid_nflog_group() {
        for group in [0, 33] {
            let error = Agent::with_dataplane_and_decision_audit(
                Store::in_memory().unwrap(),
                FakeDataplane::default(),
                Duration::from_secs(1),
                Some(DecisionAuditConfig {
                    store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                    group,
                    host_id: "test-host".into(),
                }),
            )
            .unwrap_err();
            assert!(matches!(error, AgentError::InvalidDecisionAuditGroup));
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
