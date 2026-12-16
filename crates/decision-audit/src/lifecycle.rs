//! One owner for potentially blocking collector startup, updates and teardown.
//! Callers only exchange state with that owner. No collector operation runs
//! while holding the shared state lock.

use crate::{
    CollectorConfig, DecisionCollector, DecisionStore,
    collector::{CollectorError, validate_config, validate_context},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CollectorStatus {
    /// Initializing the listener or applying the latest requested context.
    Starting,
    /// The listener is live and has acknowledged the latest context.
    Running,
    /// Initialization or collection failed. The worker has released the collector.
    Failed(String),
    /// No more updates will be accepted. Teardown may still be draining SQLite.
    Stopping,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Context {
    revision: u64,
    fingerprint: String,
}

#[derive(Debug)]
struct State {
    status: CollectorStatus,
    // One replaceable value, even if listener initialization stalls.
    desired: Context,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

/// Nonblocking lifecycle handle for one router. Keep the handle while it is
/// starting or stopping. Only start a replacement once it reaches a terminal
/// state. Dropping the handle requests stop and detaches the lifecycle worker.
#[derive(Debug)]
pub struct AsyncDecisionCollector {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

impl AsyncDecisionCollector {
    /// Validate configuration and spawn the owner. Namespace and socket errors
    /// are reported through [`Self::status`] after startup.
    pub fn start_in_network_namespace(
        namespace: &str,
        store: DecisionStore,
        config: CollectorConfig,
    ) -> Result<Self, CollectorError> {
        validate_config(namespace, &config)?;
        let namespace = namespace.to_owned();
        let initial = Context {
            revision: config.applied_revision,
            fingerprint: config.enforcement_fingerprint.clone(),
        };
        Self::spawn(initial, move || {
            DecisionCollector::start_in_network_namespace(&namespace, store, config)
        })
    }

    fn spawn<C: ManagedCollector>(
        initial: Context,
        start: impl FnOnce() -> Result<C, CollectorError> + Send + 'static,
    ) -> Result<Self, CollectorError> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                status: CollectorStatus::Starting,
                desired: initial.clone(),
            }),
            changed: Condvar::new(),
        });
        let owner = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("vnet-audit-lifecycle".into())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| run(&owner, initial, start)));
                let mut state = owner.state.lock().expect("collector state poisoned");
                state.status = match result {
                    Ok(Ok(())) => CollectorStatus::Stopped,
                    Ok(Err(error)) => CollectorStatus::Failed(error),
                    Err(_) => CollectorStatus::Failed("collector lifecycle worker panicked".into()),
                };
            })
            .map_err(|error| CollectorError::Initialize(error.to_string()))?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.shared.state.lock().expect("collector state poisoned")
    }

    pub fn status(&self) -> CollectorStatus {
        self.state().status.clone()
    }

    pub fn is_running(&self) -> bool {
        self.state().status == CollectorStatus::Running
    }

    /// Check the acknowledged context before enabling the corresponding rules.
    pub fn is_ready_for(&self, revision: u64, fingerprint: &str) -> bool {
        let state = self.state();
        state.status == CollectorStatus::Running
            && state.desired.revision == revision
            && state.desired.fingerprint == fingerprint
    }

    /// Replace the pending context. Use [`Self::is_ready_for`] to confirm it took effect.
    /// Repeating an identical request preserves an existing acknowledgment.
    pub fn update_context(&self, revision: u64, fingerprint: String) -> Result<(), CollectorError> {
        validate_context(revision, &fingerprint)?;
        let mut state = self.state();
        if !matches!(
            state.status,
            CollectorStatus::Starting | CollectorStatus::Running
        ) {
            return Err(CollectorError::Closed);
        }
        let next = Context {
            revision,
            fingerprint,
        };
        if state.desired != next {
            state.desired = next;
            state.status = CollectorStatus::Starting;
            self.shared.changed.notify_one();
        }
        Ok(())
    }

    /// Cancel pending updates without waiting for startup, I/O or thread joins.
    pub fn request_stop(&self) {
        let mut state = self.state();
        if matches!(
            state.status,
            CollectorStatus::Starting | CollectorStatus::Running
        ) {
            state.status = CollectorStatus::Stopping;
            self.shared.changed.notify_one();
        }
    }

    /// Wait for the owner to finish draining the collector during final shutdown.
    /// Do not call this while holding a network writer or renewal deadline.
    pub fn stop_and_join(&mut self) {
        self.request_stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for AsyncDecisionCollector {
    fn drop(&mut self) {
        self.request_stop();
        // Dropping the JoinHandle detaches. The worker still owns the collector.
    }
}

trait ManagedCollector {
    fn live(&self) -> bool;
    fn apply(&self, context: &Context) -> Result<(), CollectorError>;
}

impl ManagedCollector for DecisionCollector {
    fn live(&self) -> bool {
        self.is_running()
    }
    fn apply(&self, context: &Context) -> Result<(), CollectorError> {
        self.update_context(context.revision, context.fingerprint.clone())
    }
}

fn run<C: ManagedCollector>(
    shared: &Shared,
    mut current: Context,
    start: impl FnOnce() -> Result<C, CollectorError>,
) -> Result<(), String> {
    if shared
        .state
        .lock()
        .expect("collector state poisoned")
        .status
        == CollectorStatus::Stopping
    {
        return Ok(());
    }
    let collector = start().map_err(|error| error.to_string())?;
    loop {
        let live = collector.live();
        let mut state = shared.state.lock().expect("collector state poisoned");
        if state.status == CollectorStatus::Stopping {
            return Ok(());
        }
        if !live {
            state.status = CollectorStatus::Stopping;
            return Err("NFLOG collector exited unexpectedly".into());
        }
        if state.desired != current {
            current = state.desired.clone();
            drop(state);
            if let Err(error) = collector.apply(&current) {
                shared
                    .state
                    .lock()
                    .expect("collector state poisoned")
                    .status = CollectorStatus::Stopping;
                return Err(error.to_string());
            }
            continue;
        }
        state.status = CollectorStatus::Running;
        // Check for an unexpected socket-reader exit even on an idle router.
        drop(
            shared
                .changed
                .wait_timeout(state, Duration::from_millis(100))
                .expect("collector state poisoned"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc::{self, Receiver, Sender},
        },
        time::Instant,
    };

    const TIMEOUT: Duration = Duration::from_secs(3);

    fn context(revision: u64) -> Context {
        Context {
            revision,
            fingerprint: format!("{revision:064x}"),
        }
    }

    fn wait_until(mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + TIMEOUT;
        while !done() {
            assert!(
                Instant::now() < deadline,
                "worker did not reach expected state"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    struct Gate {
        entered: Sender<()>,
        release: Receiver<()>,
    }

    impl Gate {
        fn new() -> (Self, Receiver<()>, Sender<()>) {
            let (entered, waiting) = mpsc::channel();
            let (open, release) = mpsc::channel();
            (Self { entered, release }, waiting, open)
        }

        fn block(&self) {
            self.entered.send(()).unwrap();
            self.release.recv_timeout(TIMEOUT).unwrap();
        }
    }

    #[derive(Default)]
    struct Probe {
        applied: Arc<Mutex<Vec<Context>>>,
        exited: Arc<AtomicBool>,
        updating: Option<Gate>,
        _teardown: Option<DropGate>,
        fail_update: bool,
    }

    impl ManagedCollector for Probe {
        fn live(&self) -> bool {
            !self.exited.load(Ordering::Acquire)
        }

        fn apply(&self, context: &Context) -> Result<(), CollectorError> {
            if let Some(gate) = &self.updating {
                gate.block();
            }
            if self.fail_update {
                return Err(CollectorError::Config("test update failure"));
            }
            self.applied.lock().unwrap().push(context.clone());
            Ok(())
        }
    }

    struct DropGate(Gate);

    impl Drop for DropGate {
        fn drop(&mut self) {
            self.0.block();
        }
    }

    #[test]
    fn public_api_validates_before_spawn_and_reports_namespace_failure_asynchronously() {
        let store = DecisionStore::open_in_memory(Default::default()).unwrap();
        let config = CollectorConfig {
            network_id: "blue".into(),
            ..Default::default()
        };
        assert!(matches!(
            AsyncDecisionCollector::start_in_network_namespace(
                "invalid/name",
                store.clone(),
                config.clone()
            ),
            Err(CollectorError::Config(_))
        ));
        let absent = format!("vnet-audit-missing-{}", std::process::id());
        let mut handle =
            AsyncDecisionCollector::start_in_network_namespace(&absent, store, config).unwrap();
        wait_until(
            || matches!(handle.status(), CollectorStatus::Failed(error) if !error.is_empty()),
        );
        handle.stop_and_join();
    }

    #[test]
    fn blocked_start_coalesces_to_one_latest_context_and_acknowledges_it() {
        let (gate, waiting, open) = Gate::new();
        let probe = Probe::default();
        let applied = Arc::clone(&probe.applied);
        let mut handle = AsyncDecisionCollector::spawn(context(1), move || {
            gate.block();
            Ok(probe)
        })
        .unwrap();
        waiting.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(handle.status(), CollectorStatus::Starting);
        for revision in 2..=10_000 {
            handle
                .update_context(revision, context(revision).fingerprint)
                .unwrap();
        }
        let latest = context(10_000);
        assert!(!handle.is_ready_for(latest.revision, &latest.fingerprint));
        open.send(()).unwrap();
        wait_until(|| handle.is_ready_for(latest.revision, &latest.fingerprint));
        assert!(!handle.is_ready_for(1, &context(1).fingerprint));
        handle
            .update_context(latest.revision, latest.fingerprint.clone())
            .unwrap();
        assert!(handle.is_running());
        assert!(
            handle
                .update_context(0, latest.fingerprint.clone())
                .is_err()
        );
        assert!(handle.update_context(2, "bad".into()).is_err());
        assert!(handle.is_ready_for(latest.revision, &latest.fingerprint));
        handle.stop_and_join();
        assert_eq!(handle.status(), CollectorStatus::Stopped);
        assert_eq!(*applied.lock().unwrap(), [latest]);
    }

    #[test]
    fn stop_during_start_discards_pending_update_and_returns_before_teardown() {
        let (start, starting, start_done) = Gate::new();
        let (stop, stopping, stop_done) = Gate::new();
        let probe = Probe {
            _teardown: Some(DropGate(stop)),
            ..Default::default()
        };
        let applied = Arc::clone(&probe.applied);
        let mut handle = AsyncDecisionCollector::spawn(context(1), move || {
            start.block();
            Ok(probe)
        })
        .unwrap();
        starting.recv_timeout(TIMEOUT).unwrap();
        handle.update_context(2, context(2).fingerprint).unwrap();
        handle.request_stop();
        assert_eq!(handle.status(), CollectorStatus::Stopping);
        start_done.send(()).unwrap();
        stopping.recv_timeout(TIMEOUT).unwrap();
        handle.request_stop();
        assert_eq!(handle.status(), CollectorStatus::Stopping);
        assert!(matches!(
            handle.update_context(3, context(3).fingerprint),
            Err(CollectorError::Closed)
        ));
        stop_done.send(()).unwrap();
        handle.stop_and_join();
        assert_eq!(handle.status(), CollectorStatus::Stopped);
        assert!(applied.lock().unwrap().is_empty());
    }

    #[test]
    fn stop_supersedes_updates_queued_behind_an_in_flight_update() {
        let (gate, waiting, open) = Gate::new();
        let probe = Probe {
            updating: Some(gate),
            ..Default::default()
        };
        let applied = Arc::clone(&probe.applied);
        let mut handle = AsyncDecisionCollector::spawn(context(1), move || Ok(probe)).unwrap();
        wait_until(|| handle.is_running());
        handle.update_context(2, context(2).fingerprint).unwrap();
        waiting.recv_timeout(TIMEOUT).unwrap();
        assert!(!handle.is_running());
        handle.update_context(3, context(3).fingerprint).unwrap();
        handle.request_stop();
        open.send(()).unwrap();
        handle.stop_and_join();
        assert_eq!(handle.status(), CollectorStatus::Stopped);
        assert_eq!(*applied.lock().unwrap(), [context(2)]);
    }

    #[test]
    fn drop_detaches_even_while_collector_teardown_is_blocked() {
        let (gate, waiting, open) = Gate::new();
        let probe = Probe {
            _teardown: Some(DropGate(gate)),
            ..Default::default()
        };
        let handle = AsyncDecisionCollector::spawn(context(1), move || Ok(probe)).unwrap();
        wait_until(|| handle.is_running());
        let shared = Arc::clone(&handle.shared);
        drop(handle);
        waiting.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(
            shared.state.lock().unwrap().status,
            CollectorStatus::Stopping
        );
        open.send(()).unwrap();
        wait_until(|| shared.state.lock().unwrap().status == CollectorStatus::Stopped);
    }

    #[test]
    fn startup_update_and_unexpected_exit_failures_are_terminal() {
        let mut failed = AsyncDecisionCollector::spawn(context(1), || {
            Err::<Probe, _>(CollectorError::Initialize("test start failure".into()))
        })
        .unwrap();
        wait_until(
            || matches!(failed.status(), CollectorStatus::Failed(s) if s.contains("test start failure")),
        );
        failed.stop_and_join();
        assert!(matches!(
            failed.update_context(2, context(2).fingerprint),
            Err(CollectorError::Closed)
        ));

        let mut failed = AsyncDecisionCollector::spawn(context(1), || {
            Ok(Probe {
                fail_update: true,
                ..Default::default()
            })
        })
        .unwrap();
        wait_until(|| failed.is_running());
        failed.update_context(2, context(2).fingerprint).unwrap();
        wait_until(
            || matches!(failed.status(), CollectorStatus::Failed(s) if s.contains("test update failure")),
        );
        failed.stop_and_join();

        let probe = Probe::default();
        let exited = Arc::clone(&probe.exited);
        let mut failed = AsyncDecisionCollector::spawn(context(1), move || Ok(probe)).unwrap();
        wait_until(|| failed.is_running());
        exited.store(true, Ordering::Release);
        wait_until(
            || matches!(failed.status(), CollectorStatus::Failed(s) if s.contains("exited unexpectedly")),
        );
        failed.stop_and_join();
    }
}
