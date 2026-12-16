use super::authority::*;
use super::*;
use crate::DecisionCollectorHandle;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use vnet_decision_audit::CollectorStatus;
use vnet_overlay::{OverlayConfig, OverlayContext};

const PRIVATE_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

struct Fixture {
    cfg: RemoteAgentConfig,
    dir: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(fresh_challenge());
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let key = dir.join("key");
        fs::write(&key, format!("{PRIVATE_KEY}\n")).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            cfg: RemoteAgentConfig {
                controller_url: "https://localhost".into(),
                controller_id: "controller".into(),
                node: "a".into(),
                network: "blue".into(),
                ca_certificate: key.clone(),
                client_certificate: key.clone(),
                client_private_key: key.clone(),
                wireguard_private_key: key,
                tunnel_addresses: vec!["172.20.0.1/32".parse().unwrap()],
                listen_port: 51820,
                tunnel_mtu: 1420,
                accepted_state: dir.join("state"),
                max_lease_seconds: 6,
                decision_audit: None,
                decision_audit_export: false,
            },
            dir,
        }
    }
    fn response(&self, revision: i64) -> PullResponse {
        let key = vnet_overlay::PrivateKey::parse(PRIVATE_KEY)
            .unwrap()
            .public_key();
        let payload = serde_json::json!({
            "schemaVersion":1,"state":"present",
            "networkConfig":{"network":{"name":"blue","cidr":"10.0.0.0/16","default_policy":"deny","encryption":"wireguard"},"subnets":[{"name":"pods","cidr":"10.0.1.0/24"}],"policies":[],"dns":null,"gateway":null},
            "endpoints":[],"policyEndpoints":[],"localNode":{"identity":"a","tunnelPublicKey":key.as_str(),"endpoint":null,"allowedPrefixes":["10.0.1.0/24"]},
            "peers":[{"identity":"b","tunnelPublicKey":PRIVATE_KEY,"endpoint":"192.0.2.2:51820","allowedPrefixes":["10.0.2.0/24"]}]
        });
        PullResponse {
            controller: "controller".into(),
            node: "a".into(),
            network: "blue".into(),
            challenge: "fresh".into(),
            revision,
            duration_seconds: 10,
            digest: digest_payload(&payload).unwrap(),
            payload,
            grant_id: revision,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[derive(Default)]
struct Router {
    events: RefCell<Vec<&'static str>>,
    open: Cell<bool>,
    unhealthy: Cell<Option<&'static str>>,
    elapsed: Cell<u64>,
    during_apply: Cell<u64>,
    ttl: Cell<Option<Duration>>,
    owns_dns: Cell<bool>,
    tunnel_health: Cell<Option<bool>>,
    tunnel_configured_for: RefCell<Vec<Duration>>,
    overlay_inspections: RefCell<VecDeque<bool>>,
    policy_health_calls: Cell<usize>,
    policy_health_diverges_after: Cell<Option<usize>>,
    dns_state: RefCell<VecDeque<bool>>,
    endpoint_routes: RefCell<VecDeque<bool>>,
    policy_endpoint_ids: RefCell<Vec<String>>,
    capture_installed: Cell<bool>,
    capture_contexts: Arc<Mutex<Vec<(u64, String)>>>,
    collector_running: Arc<Mutex<Option<Arc<AtomicBool>>>>,
}

struct FakeDecisionCollector {
    running: Arc<AtomicBool>,
    contexts: Arc<Mutex<Vec<(u64, String)>>>,
}

impl DecisionCollectorHandle for FakeDecisionCollector {
    fn status(&self) -> CollectorStatus {
        if self.is_running() {
            CollectorStatus::Running
        } else {
            CollectorStatus::Stopped
        }
    }
    fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
    fn is_ready_for(&self, generation: u64, fingerprint: &str) -> bool {
        self.is_running()
            && self
                .contexts
                .lock()
                .unwrap()
                .last()
                .is_some_and(|(current, value)| *current == generation && value == fingerprint)
    }
    fn update_context(&self, generation: u64, fingerprint: String) -> Result<(), String> {
        self.contexts
            .lock()
            .unwrap()
            .push((generation, fingerprint));
        Ok(())
    }
    fn request_stop(&self) {
        self.running.store(false, Ordering::Release);
    }
    fn stop_and_join(&mut self) {
        self.running.store(false, Ordering::Release);
    }
}
impl Router {
    fn step(&self, event: &'static str) -> Result<(), RemoteAgentError> {
        self.events.borrow_mut().push(event);
        if self.unhealthy.get() == Some(event) {
            Err(RemoteAgentError::Authority(event.into()))
        } else {
            Ok(())
        }
    }
    fn run(
        &self,
        f: &Fixture,
        session: &mut Session,
        response: &PullResponse,
    ) -> Result<ReportStatus, RemoteAgentError> {
        apply(
            &f.cfg,
            session,
            response,
            self,
            ProcessLifetime::Resident,
            || Ok(Duration::from_secs(self.elapsed.get())),
        )
    }
}

#[test]
fn same_revision_tunnel_loss_reports_degraded_and_recovers_without_reapply() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    let response = f.response(5);

    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Applied
    );
    router.events.borrow_mut().clear();
    router.tunnel_health.set(Some(false));
    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Degraded
    );
    assert_eq!(session.applied_revision, Some(5));
    assert!(
        router.open.get(),
        "tunnel loss must not enable plaintext fallback"
    );
    let degraded_events = std::mem::take(&mut *router.events.borrow_mut());
    assert!(!degraded_events.contains(&"close"));
    assert!(!degraded_events.contains(&"policy"));
    assert!(!degraded_events.contains(&"overlay"));

    router.tunnel_health.set(Some(true));
    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Applied
    );
    assert!(router.open.get());
}

#[test]
fn policy_endpoint_inventory_reaches_router_without_local_assignment() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    let mut response = f.response(8);
    let endpoint_id = "0123456789abcdef0123456789abcdef";
    response.payload["policyEndpoints"] = serde_json::json!([{
        "id": endpoint_id,
        "network": "blue",
        "subnet": "pods",
        "name": "remote-endpoint",
        "address": "10.0.1.9"
    }]);
    response.digest = digest_payload(&response.payload).unwrap();

    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Applied
    );
    assert_eq!(
        router.policy_endpoint_ids.borrow().as_slice(),
        [endpoint_id]
    );
}

#[test]
fn malformed_direct_peer_inventory_closes_the_authority_gate() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    let first = f.response(8);
    assert_eq!(
        router.run(&f, &mut session, &first).unwrap(),
        ReportStatus::Applied
    );
    assert!(router.open.get());

    let mut malformed = f.response(9);
    malformed.payload["directPeers"] = serde_json::json!([{
        "network":"green",
        "cidr":"10.1.0.0/16",
        "subnets":[{"name":"db","cidr":"10.1.1.0/24"}],
        "policies":[],
        "endpoints":[
            {"id":"0123456789abcdef0123456789abcdef","subnet":"db","address":"10.1.1.9"},
            {"id":"0123456789abcdef0123456789abcdef","subnet":"db","address":"10.1.1.10"}
        ],
        "nodes":[]
    }]);
    malformed.digest = digest_payload(&malformed.payload).unwrap();

    assert!(matches!(
        router.run(&f, &mut session, &malformed),
        Err(RemoteAgentError::InvalidSnapshot(_))
    ));
    assert!(!router.open.get());
    assert!(router.events.borrow().contains(&"close"));
}

impl RouterWriter for Router {
    fn close(&self) -> Result<(), RemoteAgentError> {
        self.open.set(false);
        self.step("close")
    }
    fn arm(
        &self,
        remaining: &dyn Fn() -> Result<Duration, RemoteAgentError>,
    ) -> Result<(), RemoteAgentError> {
        let ttl = remaining()?;
        self.step("arm")?;
        self.open.set(true);
        self.ttl.set(Some(ttl));
        Ok(())
    }
    fn gate(&self) -> Result<vnet_dataplane::LeaseGateState, RemoteAgentError> {
        self.step("gate")?;
        Ok(vnet_dataplane::LeaseGateState {
            installed: true,
            open_ipv4: self.open.get(),
            open_ipv6: self.open.get(),
        })
    }
    fn policy(
        &self,
        _: &NetworkConfig,
        _: &[Endpoint],
        policy_endpoints: &[Endpoint],
        _: &[Endpoint],
        _: &[DirectPeer],
    ) -> Result<(), RemoteAgentError> {
        self.step("policy")?;
        self.capture_installed.set(false);
        self.policy_endpoint_ids.replace(
            policy_endpoints
                .iter()
                .map(|endpoint| endpoint.id.clone())
                .collect(),
        );
        Ok(())
    }
    fn capture_namespace_identity(&self, _: &str) -> Result<(u64, u64), RemoteAgentError> {
        self.step("capture-namespace")?;
        Ok((7, 11))
    }
    fn update_decision_capture(
        &self,
        _: &NetworkConfig,
        _: &[Endpoint],
        _: &[Endpoint],
        _: &[vnet_core::PeeringNetworkSpec],
        capture: Option<vnet_dataplane::DecisionCaptureConfig>,
        _: (&str, (u64, u64)),
    ) -> Result<(), RemoteAgentError> {
        assert!(capture.is_some());
        self.step("capture-update")?;
        self.capture_installed.set(true);
        Ok(())
    }
    fn clear_decision_capture(&self) -> Result<(), RemoteAgentError> {
        self.step("clear-capture")?;
        self.capture_installed.set(false);
        Ok(())
    }
    fn enforcement_fingerprint(&self, _: &NetworkConfig) -> Result<String, RemoteAgentError> {
        self.step("enforcement-fingerprint").map(|_| "f".repeat(64))
    }
    fn start_decision_collector(
        &self,
        _: vnet_decision_audit::DecisionStore,
        config: vnet_decision_audit::CollectorConfig,
    ) -> Result<Box<dyn DecisionCollectorHandle>, RemoteAgentError> {
        self.step("start-collector")?;
        self.capture_contexts
            .lock()
            .unwrap()
            .push((config.applied_revision, config.enforcement_fingerprint));
        let running = Arc::new(AtomicBool::new(
            self.unhealthy.get() != Some("listener-exited"),
        ));
        *self.collector_running.lock().unwrap() = Some(Arc::clone(&running));
        Ok(Box::new(FakeDecisionCollector {
            running,
            contexts: Arc::clone(&self.capture_contexts),
        }))
    }
    fn overlay(&self, desired: &OverlayConfig) -> Result<(), RemoteAgentError> {
        assert_eq!(
            desired
                .local_addresses()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["172.20.0.1/32"]
        );
        assert_eq!(
            desired.context().socket_namespace(),
            &vnet_overlay::SocketNamespace::Root
        );
        assert_eq!(
            desired.peers()[0]
                .allowed_prefixes()
                .iter()
                .next()
                .unwrap()
                .to_string(),
            "10.0.2.0/24"
        );
        self.elapsed
            .set(self.elapsed.get() + self.during_apply.get());
        self.step("overlay")
    }
    fn inspect_overlay(&self, _: &OverlayConfig) -> Result<bool, RemoteAgentError> {
        self.step("inspect-overlay")?;
        Ok(self
            .overlay_inspections
            .borrow_mut()
            .pop_front()
            .unwrap_or(true))
    }
    fn tunnel_healthy(
        &self,
        _: &OverlayConfig,
        configured_for: Duration,
    ) -> Result<bool, RemoteAgentError> {
        self.step("tunnel-health")?;
        self.tunnel_configured_for.borrow_mut().push(configured_for);
        Ok(self.tunnel_health.get().unwrap_or(true))
    }
    fn endpoint_state_ready(
        &self,
        _: &NetworkConfig,
        _: &[Endpoint],
    ) -> Result<bool, RemoteAgentError> {
        self.step("endpoint-routes")?;
        Ok(self
            .endpoint_routes
            .borrow_mut()
            .pop_front()
            .unwrap_or(true))
    }
    fn policy_health(&self, _: &NetworkConfig) -> Result<String, RemoteAgentError> {
        self.step("policy-health")?;
        let call = self.policy_health_calls.get() + 1;
        self.policy_health_calls.set(call);
        Ok(
            if self
                .policy_health_diverges_after
                .get()
                .is_some_and(|threshold| call >= threshold)
            {
                "e".repeat(64)
            } else {
                "f".repeat(64)
            },
        )
    }
    fn owns_dns(&self) -> bool {
        self.owns_dns.get()
    }
    fn dns(&self, _: &NetworkConfig) -> Result<bool, RemoteAgentError> {
        self.step("dns").map(|_| true)
    }
    fn dns_state_ready(
        &self,
        config: &NetworkConfig,
        _endpoints: &[Endpoint],
    ) -> Result<bool, RemoteAgentError> {
        Ok(self.dns(config)? && self.dns_state.borrow_mut().pop_front().unwrap_or(true))
    }
    fn retire(&self, _: &OverlayContext) -> Result<(), RemoteAgentError> {
        self.step("retire")
    }
    fn remove(&self, _: &[Endpoint]) -> Result<(), RemoteAgentError> {
        self.step("remove")
    }
}

#[test]
fn tunnel_loss_on_overlay_repair_path_reports_degraded_without_resetting_handshake_grace() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    let response = f.response(5);

    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Applied
    );
    router.events.borrow_mut().clear();
    session.overlay_configured_at = Some(Instant::now() - Duration::from_secs(181));
    router
        .overlay_inspections
        .borrow_mut()
        .extend([false, true]);
    router.tunnel_health.set(Some(false));

    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Degraded
    );
    assert_eq!(session.applied_revision, Some(5));
    assert!(
        router.open.get(),
        "tunnel loss must not enable plaintext fallback"
    );
    let events = router.events.take();
    assert_eq!(
        events.iter().filter(|event| **event == "overlay").count(),
        1
    );
    assert!(events.contains(&"tunnel-health"));
    assert!(router.tunnel_configured_for.borrow()[1] >= Duration::from_secs(181));
}

#[test]
fn same_revision_retry_after_failed_new_revision_restarts_handshake_grace() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    let old = f.response(5);
    assert_eq!(
        router.run(&f, &mut session, &old).unwrap(),
        ReportStatus::Applied
    );

    let replacement = f.response(6);
    router.unhealthy.set(Some("policy-health"));
    assert!(router.run(&f, &mut session, &replacement).is_err());
    router.unhealthy.set(None);
    session.overlay_configured_at = Some(Instant::now() - Duration::from_secs(181));

    assert_eq!(
        router.run(&f, &mut session, &replacement).unwrap(),
        ReportStatus::Applied
    );
    assert_eq!(session.applied_revision, Some(6));
    let configured_for = router.tunnel_configured_for.borrow();
    assert!(configured_for.last().unwrap() < &Duration::from_secs(10));
}

#[test]
fn listener_failure_still_revalidates_enforcement_before_arming() {
    let mut f = Fixture::new();
    f.cfg.decision_audit = Some(DecisionAuditConfig {
        store: vnet_decision_audit::DecisionStore::open_in_memory(Default::default()).unwrap(),
        host_id: "host".into(),
        group: 16,
    });
    let router = Router::default();
    let mut session = Session::default();
    let response = f.response(5);
    router.unhealthy.set(Some("start-collector"));
    router.policy_health_diverges_after.set(Some(2));

    assert!(router.run(&f, &mut session, &response).is_err());
    let events = router.events.take();
    assert!(events.contains(&"close"));
    assert!(!router.open.get());
}

#[test]
fn changed_authority_and_same_revision_healthy_renewal() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    router.elapsed.set(1);
    router.during_apply.set(2);
    let r = f.response(4);
    assert_eq!(
        router.run(&f, &mut session, &r).unwrap(),
        ReportStatus::Applied
    );
    assert_eq!(router.ttl.get(), Some(Duration::from_secs(3)));
    let first = router.events.take();
    assert_eq!(first.first(), Some(&"close"));
    assert_eq!(first.last(), Some(&"arm"));
    assert!(first.iter().position(|e| *e == "policy") < first.iter().position(|e| *e == "overlay"));
    let state: Value = serde_json::from_slice(&fs::read(&f.cfg.accepted_state).unwrap()).unwrap();
    assert_eq!(state["revision"], 4);
    assert_eq!(
        fs::metadata(&f.cfg.accepted_state)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    router.elapsed.set(1);
    assert_eq!(
        router.run(&f, &mut session, &r).unwrap(),
        ReportStatus::Applied
    );
    assert_eq!(router.ttl.get(), Some(Duration::from_secs(5)));
    let renewed = router.events.take();
    for needed in [
        "gate",
        "inspect-overlay",
        "endpoint-routes",
        "dns",
        "policy-health",
        "arm",
    ] {
        assert!(renewed.contains(&needed));
    }
    for forbidden in ["close", "policy", "overlay"] {
        assert!(!renewed.contains(&forbidden));
    }
    let mut restarted = Session::default();
    router.run(&f, &mut restarted, &r).unwrap();
    assert!(router.events.take().contains(&"policy"));
}

fn enable_decision_capture(fixture: &mut Fixture) {
    fixture.cfg.decision_audit = Some(DecisionAuditConfig {
        store: vnet_decision_audit::DecisionStore::open_in_memory(
            vnet_decision_audit::Retention::default(),
        )
        .unwrap(),
        group: 17,
        host_id: "remote-node".into(),
    });
}

#[test]
fn remote_capture_listener_and_exact_generation_precede_lease_arm() {
    let mut f = Fixture::new();
    enable_decision_capture(&mut f);
    let router = Router::default();
    let mut session = Session::default();
    let response = f.response(13);

    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Applied
    );
    assert!(router.capture_installed.get());
    let events = router.events.take();
    let position = |event| events.iter().position(|seen| *seen == event).unwrap();
    assert!(position("close") < position("policy"));
    assert!(position("policy") < position("overlay"));
    assert!(position("policy-health") < position("start-collector"));
    assert!(position("start-collector") < position("capture-update"));
    assert!(position("capture-update") < position("arm"));
    assert_eq!(
        router.capture_contexts.lock().unwrap()[0],
        (13, "f".repeat(64))
    );

    // A converged renewal retains the listener and does not rewrite policy.
    router.run(&f, &mut session, &response).unwrap();
    let renewed = router.events.take();
    assert!(renewed.contains(&"capture-update"));
    assert!(!renewed.contains(&"start-collector"));
    assert_eq!(renewed.last(), Some(&"arm"));

    // An exited listener is repaired under the closed-to-open lease sequence.
    router
        .collector_running
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .store(false, Ordering::Release);
    router.run(&f, &mut session, &response).unwrap();
    let repaired = router.events.take();
    let position = |event| repaired.iter().position(|seen| *seen == event).unwrap();
    assert!(position("start-collector") < position("capture-update"));
    assert!(position("capture-update") < position("arm"));
}

#[test]
fn remote_capture_shutdown_closes_gate_then_removes_observer_rules() {
    let mut f = Fixture::new();
    enable_decision_capture(&mut f);
    let router = Router::default();
    let mut session = Session::default();
    router.run(&f, &mut session, &f.response(16)).unwrap();
    router.events.take();

    router.close().unwrap();
    shutdown_capture(&mut session, &router).unwrap();

    assert!(!router.open.get());
    assert!(!router.capture_installed.get());
    assert!(!session.capture_is_active());
    let events = router.events.take();
    assert_eq!(events.first(), Some(&"close"));
    assert_eq!(events.last(), Some(&"clear-capture"));
}

#[test]
fn remote_capture_rule_failure_preserves_the_verified_lease_and_retries() {
    let mut f = Fixture::new();
    enable_decision_capture(&mut f);
    let router = Router::default();
    router.unhealthy.set(Some("capture-update"));
    let mut session = Session::default();

    assert_eq!(
        router.run(&f, &mut session, &f.response(14)).unwrap(),
        ReportStatus::Applied
    );
    assert!(router.open.get());
    assert_eq!(session.applied_revision, Some(14));
    assert!(!router.capture_installed.get());
    let events = router.events.take();
    assert!(events.contains(&"capture-update"));
    assert_eq!(events.iter().filter(|event| **event == "close").count(), 1);
    assert_eq!(events.last(), Some(&"arm"));
    assert!(!session.capture_is_active());
    assert!(
        !router
            .collector_running
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .load(Ordering::Acquire)
    );

    router.unhealthy.set(None);
    assert_eq!(
        router.run(&f, &mut session, &f.response(14)).unwrap(),
        ReportStatus::Applied
    );
    assert!(router.open.get());
    assert!(router.capture_installed.get());
    assert!(session.capture_is_active());
    let recovered = router.events.take();
    assert!(!recovered.contains(&"close"));
    assert_eq!(recovered.last(), Some(&"arm"));
}

#[test]
fn failed_capture_listener_restart_keeps_policy_for_rule_cleanup() {
    let mut f = Fixture::new();
    enable_decision_capture(&mut f);
    let router = Router::default();
    let mut session = Session::default();
    let response = f.response(18);
    router.run(&f, &mut session, &response).unwrap();
    assert!(router.capture_installed.get());
    router.events.take();

    router
        .collector_running
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .store(false, Ordering::Release);
    router.unhealthy.set(Some("start-collector"));

    for _ in 0..2 {
        assert_eq!(
            router.run(&f, &mut session, &response).unwrap(),
            ReportStatus::Applied
        );
        assert!(router.open.get());
        assert!(router.capture_installed.get());
        assert!(!session.capture_is_active());
        let events = router.events.take();
        assert_eq!(
            events.iter().filter(|e| **e == "start-collector").count(),
            1
        );
        assert!(!events.contains(&"close"));
        assert!(!events.contains(&"policy"));
        assert_eq!(events.last(), Some(&"arm"));
    }

    close_and_shutdown_capture(&mut session, &router).unwrap();
    assert!(!router.capture_installed.get());
    assert_eq!(router.events.take(), ["close", "clear-capture"]);
}

#[test]
fn unavailable_capture_listener_allows_initial_apply_and_recovers_on_renewal() {
    for failure in ["capture-namespace", "start-collector", "listener-exited"] {
        let mut f = Fixture::new();
        enable_decision_capture(&mut f);
        let router = Router::default();
        let mut session = Session::default();
        let response = f.response(18);
        router.unhealthy.set(Some(failure));
        assert_eq!(
            router.run(&f, &mut session, &response).unwrap(),
            ReportStatus::Applied
        );
        assert!(router.open.get());
        assert_eq!(session.applied_revision, Some(18));
        assert!(!router.capture_installed.get());
        assert!(!session.capture_is_active());

        router.events.take();
        router.unhealthy.set(None);
        router.run(&f, &mut session, &response).unwrap();
        assert!(session.capture_is_active());
        assert!(router.capture_installed.get());
        let events = router.events.take();
        assert!(!events.contains(&"close"));
        assert_eq!(events.last(), Some(&"arm"));
    }
}

#[test]
fn failed_shutdown_observer_cleanup_still_stops_listener() {
    let mut f = Fixture::new();
    enable_decision_capture(&mut f);
    let router = Router::default();
    let mut session = Session::default();
    router.run(&f, &mut session, &f.response(19)).unwrap();
    assert!(router.capture_installed.get());
    router.events.take();
    router.unhealthy.set(Some("clear-capture"));

    router.close().unwrap();
    assert!(shutdown_capture(&mut session, &router).is_err());

    assert!(!router.open.get());
    assert!(router.capture_installed.get());
    assert!(!session.capture_is_active());
    assert!(
        router
            .collector_running
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|running| !running.load(Ordering::Acquire))
    );
}

#[test]
fn failed_gate_close_still_clears_capture_rules_and_stops_listener() {
    let mut f = Fixture::new();
    enable_decision_capture(&mut f);
    let router = Router::default();
    let mut session = Session::default();
    router.run(&f, &mut session, &f.response(20)).unwrap();
    assert!(router.capture_installed.get());
    router.events.take();
    router.unhealthy.set(Some("close"));

    assert!(close_and_shutdown_capture(&mut session, &router).is_err());

    assert!(!router.open.get());
    assert!(!router.capture_installed.get());
    assert!(!session.capture_is_active());
    assert!(
        router
            .collector_running
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|running| !running.load(Ordering::Acquire))
    );
    let events = router.events.take();
    assert_eq!(events.first(), Some(&"close"));
    assert_eq!(events.last(), Some(&"clear-capture"));
}

#[test]
fn remote_capture_is_disabled_by_default_and_not_started_for_late_grants() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    router.elapsed.set(6);
    assert!(router.run(&f, &mut session, &f.response(15)).is_err());
    assert!(!router.events.borrow().contains(&"start-collector"));
}

#[test]
fn accepted_watermark_is_durable_before_policy_staging() {
    let f = Fixture::new();
    let router = Router::default();
    router.unhealthy.set(Some("policy"));
    let mut session = Session::default();

    assert!(router.run(&f, &mut session, &f.response(4)).is_err());
    let durable: Value = serde_json::from_slice(&fs::read(&f.cfg.accepted_state).unwrap()).unwrap();
    assert_eq!(durable["revision"], 4);
    let events = router.events.take();
    assert!(
        events.iter().position(|event| *event == "close").unwrap()
            < events.iter().position(|event| *event == "policy").unwrap()
    );

    // A process restart that sees the durable watermark must reject an older
    // controller response before touching policy or attempting to arm a gate.
    let restarted = Router::default();
    let error = restarted
        .run(&f, &mut Session::default(), &f.response(3))
        .unwrap_err();
    assert!(matches!(error, RemoteAgentError::Conflict));
    assert!(restarted.events.take().is_empty());
    assert!(!restarted.open.get());
}

#[test]
fn same_revision_endpoint_state_drift_closes_gate_before_reconcile() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    let response = f.response(9);
    router.run(&f, &mut session, &response).unwrap();
    router.events.take();
    router.endpoint_routes.borrow_mut().extend([false, true]);

    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Applied
    );
    let repaired = router.events.take();
    let position = |event| repaired.iter().position(|seen| *seen == event).unwrap();
    assert!(position("endpoint-routes") < position("close"));
    assert!(position("close") < position("policy"));
    let post_reconcile_check = repaired
        .iter()
        .rposition(|seen| *seen == "endpoint-routes")
        .unwrap();
    assert!(position("policy") < post_reconcile_check);
    assert!(post_reconcile_check < position("arm"));
    assert_eq!(router.ttl.get(), Some(Duration::from_secs(6)));
}

#[test]
fn same_revision_dns_resolver_drift_reapplies_before_renewing_lease() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    let response = f.response(7);
    router.run(&f, &mut session, &response).unwrap();
    router.events.take();
    router.dns_state.borrow_mut().extend([false, true]);

    assert_eq!(
        router.run(&f, &mut session, &response).unwrap(),
        ReportStatus::Applied
    );
    let repaired = router.events.take();
    assert!(repaired.contains(&"close"));
    assert!(repaired.contains(&"policy"));
    assert!(repaired.contains(&"overlay"));
    assert_eq!(repaired.last(), Some(&"arm"));
}
#[test]
fn watermark_rejects_rollback_equivocation_and_controller_replacement_after_restart() {
    let mut f = Fixture::new();
    let router = Router::default();
    let r = f.response(4);
    router.run(&f, &mut Session::default(), &r).unwrap();
    router.events.take();
    let mut altered = f.response(4);
    altered.payload["peers"] = serde_json::json!([]);
    altered.digest = digest_payload(&altered.payload).unwrap();
    for invalid in [f.response(3), altered] {
        assert!(router.run(&f, &mut Session::default(), &invalid).is_err());
        assert!(router.events.take().is_empty());
    }
    f.cfg.controller_id = "replacement".into();
    let mut r = f.response(5);
    r.controller = "replacement".into();
    assert!(router.run(&f, &mut Session::default(), &r).is_err());
    assert!(router.events.take().is_empty());
}
#[test]
fn late_grant_and_expiry_during_apply_never_arm() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    router.elapsed.set(6);
    assert!(router.run(&f, &mut session, &f.response(1)).is_err());
    assert!(router.events.take().is_empty());
    router.elapsed.set(2);
    router.during_apply.set(4);
    assert!(router.run(&f, &mut session, &f.response(1)).is_err());
    assert!(!router.events.take().contains(&"arm"));
    assert!(!router.open.get());
}
#[test]
fn partial_apply_errors_close_and_keep_last_applied_revision() {
    for failure in [
        "policy",
        "overlay",
        "dns",
        "inspect-overlay",
        "endpoint-routes",
        "policy-health",
        "arm",
    ] {
        let f = Fixture::new();
        let router = Router::default();
        let mut session = Session::default();
        router.run(&f, &mut session, &f.response(1)).unwrap();
        router.events.take();
        router.unhealthy.set(Some(failure));
        assert!(router.run(&f, &mut session, &f.response(2)).is_err());
        assert!(!router.open.get());
        assert_eq!(session.applied_revision, Some(1));
        if failure != "arm" {
            assert!(!router.events.take().contains(&"arm"));
        }
    }
}
#[test]
fn withdrawal_closes_before_removing_owned_overlay_and_endpoints() {
    let f = Fixture::new();
    let router = Router::default();
    let mut session = Session::default();
    router.run(&f, &mut session, &f.response(1)).unwrap();
    router.events.take();
    let mut r = f.response(2);
    r.payload = serde_json::json!({"schemaVersion":1,"state":"withdrawn"});
    r.digest = digest_payload(&r.payload).unwrap();
    assert_eq!(
        router.run(&f, &mut session, &r).unwrap(),
        ReportStatus::Withdrawn
    );
    assert_eq!(router.events.take(), ["close", "retire", "remove"]);
    assert_eq!(session.applied_revision, None);
}
#[test]
fn wrong_local_key_or_insecure_key_cannot_stage_policy_or_open_gate() {
    for case in ["mismatch", "mode", "oversize"] {
        let f = Fixture::new();
        let router = Router::default();
        let mut r = f.response(1);
        match case {
            "mismatch" => {
                r.payload["localNode"]["tunnelPublicKey"] = serde_json::json!(PRIVATE_KEY)
            }
            "mode" => fs::set_permissions(
                &f.cfg.wireguard_private_key,
                fs::Permissions::from_mode(0o644),
            )
            .unwrap(),
            _ => fs::write(&f.cfg.wireguard_private_key, "a".repeat(1024)).unwrap(),
        }
        r.digest = digest_payload(&r.payload).unwrap();
        assert!(router.run(&f, &mut Session::default(), &r).is_err());
        let events = router.events.take();
        assert!(events.contains(&"close"));
        assert!(!events.contains(&"policy") && !events.contains(&"arm"));
    }
}

#[test]
fn lost_or_corrupt_watermark_closes_even_if_previous_gate_was_healthy() {
    for damage in ["remove", "content", "digest"] {
        let f = Fixture::new();
        let router = Router::default();
        let mut session = Session::default();
        router.run(&f, &mut session, &f.response(5)).unwrap();
        router.events.take();
        match damage {
            "remove" => fs::remove_file(&f.cfg.accepted_state).unwrap(),
            "content" => fs::write(&f.cfg.accepted_state, "{").unwrap(),
            _ => {
                let mut parsed: Value =
                    serde_json::from_slice(&fs::read(&f.cfg.accepted_state).unwrap()).unwrap();
                parsed["digest"] = serde_json::json!("invalid");
                fs::write(&f.cfg.accepted_state, serde_json::to_vec(&parsed).unwrap()).unwrap();
            }
        }
        assert!(
            router.run(&f, &mut session, &f.response(3)).is_err(),
            "{damage}"
        );
        assert!(!router.open.get(), "{damage}");
        assert!(!router.events.take().contains(&"arm"));
    }
}

struct Server {
    response: RefCell<Option<PullResponse>>,
    previous_challenge: RefCell<Option<String>>,
    replay: Cell<bool>,
    reports: RefCell<Vec<(i64, ReportStatus, Option<i64>)>>,
    reject_status: Cell<bool>,
}
impl Default for Server {
    fn default() -> Self {
        Self {
            response: Default::default(),
            previous_challenge: Default::default(),
            replay: Cell::new(false),
            reports: Default::default(),
            reject_status: Cell::new(false),
        }
    }
}
impl Transport for Server {
    async fn pull(&self, challenge: &str) -> Result<PullResponse, RemoteAgentError> {
        let mut response = self.response.take().ok_or(RemoteAgentError::Rejected(
            StatusCode::FORBIDDEN,
            String::new(),
        ))?;
        let prior = self.previous_challenge.replace(Some(challenge.into()));
        assert_ne!(prior.as_deref(), Some(challenge));
        response.challenge = if self.replay.get() {
            prior.unwrap()
        } else {
            challenge.into()
        };
        Ok(response)
    }
    async fn report(
        &self,
        receipt: &Receipt,
        status: ReportStatus,
        applied: Option<i64>,
    ) -> Result<(), RemoteAgentError> {
        self.reports
            .borrow_mut()
            .push((receipt.revision, status, applied));
        if self.reject_status.get() {
            Err(RemoteAgentError::Rejected(
                StatusCode::FORBIDDEN,
                String::new(),
            ))
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn observed_applied_and_expired_reports_never_extend_a_failed_or_replayed_grant() {
    let f = Fixture::new();
    let agent = RemoteAgent {
        config: f.cfg.clone(),
        client: Client::new(),
        sequence: AtomicI64::new(0),
        state: Default::default(),
    };
    let mut state = PollState::default();
    let server = Server::default();
    let router = Router::default();
    server.response.replace(Some(f.response(3)));
    server.reject_status.set(true);
    assert!(
        agent
            .poll(&mut state, &router, &server, ProcessLifetime::Resident)
            .await
            .is_err()
    );
    assert_eq!(server.reports.take(), [(3, ReportStatus::Applied, Some(3))]);
    assert_eq!(
        router.events.take().iter().filter(|e| **e == "arm").count(),
        1
    );
    let old_ttl = router.ttl.get();
    // Only an authenticated fresh pull can change the applied deadline.
    server.reject_status.set(false);
    server.replay.set(true);
    server.response.replace(Some(f.response(3)));
    assert!(
        agent
            .poll(&mut state, &router, &server, ProcessLifetime::Resident)
            .await
            .is_err()
    );
    assert!(router.events.take().is_empty());
    server.replay.set(false);
    let mut wrong = f.response(4);
    wrong.node = "foreign".into();
    server.response.replace(Some(wrong));
    assert!(
        agent
            .poll(&mut state, &router, &server, ProcessLifetime::Resident)
            .await
            .is_err()
    );
    assert!(router.events.take().is_empty());
    assert!(
        agent
            .poll(&mut state, &router, &server, ProcessLifetime::Resident)
            .await
            .is_err()
    );
    assert!(router.events.take().is_empty());
    assert_eq!(router.ttl.get(), old_ttl);
    assert!(server.reports.take().is_empty());
    // Simulate expiry without sleeping. The clock tracks time from request start.
    state.last_grant.as_mut().unwrap().duration = Duration::ZERO;
    assert!(
        agent
            .poll(&mut state, &router, &server, ProcessLifetime::Resident)
            .await
            .is_err()
    );
    assert_eq!(server.reports.take(), [(3, ReportStatus::Expired, Some(3))]);
    assert!(router.events.take().is_empty());
    server.response.replace(Some(f.response(4)));
    router.unhealthy.set(Some("overlay"));
    assert!(
        agent
            .poll(&mut state, &router, &server, ProcessLifetime::Resident)
            .await
            .is_err()
    );
    assert_eq!(
        server.reports.take(),
        [(4, ReportStatus::Degraded, Some(3))]
    );
    assert!(!router.open.get());
}

#[test]
fn writable_ancestor_cannot_substitute_the_watermark_directory() {
    let mut f = Fixture::new();
    let writable = f.dir.join("shared");
    let private = writable.join("agent");
    fs::create_dir_all(&private).unwrap();
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    f.cfg.accepted_state = private.join("state");
    let router = Router::default();
    assert!(
        router
            .run(&f, &mut Session::default(), &f.response(1))
            .is_err()
    );
    assert!(!router.open.get());
    assert!(!f.cfg.accepted_state.exists());
}

#[test]
fn one_shot_grant_requires_dns_that_outlives_the_process() {
    let f = Fixture::new();
    let mut response = f.response(1);
    response.payload["networkConfig"]["dns"] =
        serde_json::json!({"enabled":true,"domain":"blue.test"});
    response.digest = digest_payload(&response.payload).unwrap();
    let router = Router::default();
    let mut session = Session::default();
    router.owns_dns.set(true);
    assert!(
        apply(
            &f.cfg,
            &mut session,
            &response,
            &router,
            ProcessLifetime::OneShot,
            || Ok(Duration::ZERO)
        )
        .is_err()
    );
    assert!(!router.open.get());
    assert!(!router.events.take().contains(&"arm"));
    router.owns_dns.set(false);
    assert_eq!(
        apply(
            &f.cfg,
            &mut session,
            &response,
            &router,
            ProcessLifetime::OneShot,
            || Ok(Duration::ZERO)
        )
        .unwrap(),
        ReportStatus::Applied
    );
}
