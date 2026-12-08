//! Periodic reconciliation of controller desired state into the host dataplane.

use std::{collections::HashMap, fmt, future::Future, sync::Mutex, time::Duration};

use thiserror::Error;
use vnet_controller::{DesiredState, Store, StoreError};
use vnet_core::{Endpoint, NetworkConfig};

pub trait Dataplane: Send + Sync {
    fn reconcile(&self, config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<(), String>;
    fn remove_endpoint(&self, endpoint: &Endpoint) -> Result<(), String>;
    fn remove_network(&self, network: &str, endpoints: &[Endpoint]) -> Result<(), String>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDataplane;

impl Dataplane for SystemDataplane {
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

#[derive(Debug, Error)]
pub enum AgentError {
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
        })
    }

    pub fn dataplane(&self) -> &D {
        &self.dataplane
    }

    pub fn reconcile_once(&self) -> Result<(), AgentError> {
        for desired in self.store.desired_states()? {
            self.reconcile_state(desired)?;
        }
        Ok(())
    }

    fn reconcile_state(&self, desired: DesiredState) -> Result<(), AgentError> {
        let network = desired.name().to_owned();
        let revision = desired.revision();
        let previous = self.store.reconciliation_status(&network)?;
        if self
            .applied
            .lock()
            .expect("agent revision mutex poisoned")
            .get(&network)
            == Some(&revision)
        {
            return self.acknowledge(&desired);
        }

        let result = match &desired {
            DesiredState::Present(state) => {
                for endpoint in &state.removed_endpoints {
                    if let Err(error) = self.dataplane.remove_endpoint(endpoint) {
                        return self.record_failure(
                            &network,
                            revision,
                            previous.as_ref().and_then(|status| status.applied_revision),
                            &error,
                        );
                    }
                }
                self.dataplane.reconcile(&state.config, &state.endpoints)
            }
            DesiredState::Removed(state) => {
                self.dataplane.remove_network(&state.name, &state.endpoints)
            }
        };

        match result {
            Ok(()) => {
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
    use vnet_core::{Endpoint, NetworkConfig, NetworkSpec, SubnetSpec};

    use super::*;

    #[derive(Default)]
    struct FakeDataplane {
        results: Mutex<VecDeque<Result<(), String>>>,
        calls: Mutex<Vec<String>>,
    }

    impl FakeDataplane {
        fn failing(message: &str) -> Self {
            Self {
                results: Mutex::new(VecDeque::from([Err(message.into())])),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn result(&self, call: String) -> Result<(), String> {
            self.calls.lock().unwrap().push(call);
            self.results.lock().unwrap().pop_front().unwrap_or(Ok(()))
        }
    }

    impl Dataplane for FakeDataplane {
        fn reconcile(&self, config: &NetworkConfig, _endpoints: &[Endpoint]) -> Result<(), String> {
            self.result(format!("reconcile:{}", config.network.name))
        }

        fn remove_endpoint(&self, endpoint: &Endpoint) -> Result<(), String> {
            self.result(format!("remove-endpoint:{}", endpoint.name))
        }

        fn remove_network(&self, network: &str, _endpoints: &[Endpoint]) -> Result<(), String> {
            self.result(format!("remove-network:{network}"))
        }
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
            dns: None,
            gateway: None,
        }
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
