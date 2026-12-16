//! Namespace-scoped, bounded NFLOG collection.
//!
//! `DecisionCollector::start_in_network_namespace` opens the socket from a
//! dedicated thread after entering the named network namespace. The receiver
//! hands fixed-size metadata events to a bounded SQLite worker; queue pressure,
//! malformed input, and storage errors are counted and never affect verdicts.

use crate::{
    Attribution, CollectorConfig, DecisionStore, PolicyDecisionEvent, SharedRateLimit, nflog,
};
use std::{
    io,
    os::fd::RawFd,
    path::PathBuf,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

const NETLINK_NETFILTER: i32 = 12;
const NFULNL_MSG_CONFIG: u16 = (4 << 8) | 1;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_NONE: u8 = 0;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const MAX_QUEUE_CAPACITY: usize = 65_536;
const MAX_NFLOG_GROUP: u16 = 32;
const MAX_RATE_LIMIT_NETWORKS: usize = 1024;
const SOCKET_RCVBUF_BYTES: i32 = 256 * 1024;

#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("invalid NFLOG collector configuration: {0}")]
    Config(&'static str),
    #[error("cannot open NFLOG collector socket: {0}")]
    Socket(#[source] io::Error),
    #[error("cannot enter router network namespace: {0}")]
    Namespace(#[source] io::Error),
    #[error("NFLOG collector did not initialize: {0}")]
    Initialize(String),
    #[error("NFLOG collector initialization timed out")]
    InitializeTimeout,
    #[error("NFLOG collector is no longer accepting updates")]
    Closed,
}

struct EventContext {
    config: Arc<RwLock<CollectorConfig>>,
}

/// A running per-router NFLOG listener. Dropping it stops the receive thread,
/// drains its bounded queue, and joins both threads.
pub struct DecisionCollector {
    stopping: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    sender: Option<SyncSender<nflog::ParsedDecision>>,
    receiver_thread: Option<JoinHandle<()>>,
    writer_thread: Option<JoinHandle<()>>,
    context: Arc<RwLock<CollectorConfig>>,
}

impl std::fmt::Debug for DecisionCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionCollector").finish_non_exhaustive()
    }
}

impl DecisionCollector {
    /// Start NFLOG collection within `/run/netns/<namespace>`.
    ///
    /// The route namespace is entered only on a dedicated OS thread because
    /// Linux network namespaces are thread scoped. Socket setup and group bind
    /// finish before this function returns, so callers can leave capture rules
    /// disabled when setup fails.
    pub fn start_in_network_namespace(
        namespace: &str,
        store: DecisionStore,
        config: CollectorConfig,
    ) -> Result<Self, CollectorError> {
        validate_config(namespace, &config)?;
        let rate_limiter = SharedRateLimit::new(
            config.rate_limit_state_file.clone(),
            config.host_rate_per_second,
            config.host_burst,
            config.rate_per_second,
            config.burst,
            MAX_RATE_LIMIT_NETWORKS,
        )
        .map_err(|_| CollectorError::Config("invalid rate-limit configuration"))?;
        let (sender, receiver) = mpsc::sync_channel(config.queue_capacity);
        let stopping = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicU64::new(0));
        let suppressed = Arc::new(AtomicU64::new(0));
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let receiver_stopping = Arc::clone(&stopping);
        let receiver_running = Arc::clone(&running);
        let receiver_dropped = Arc::clone(&dropped);
        let receiver_suppressed = Arc::clone(&suppressed);
        let namespace = namespace.to_owned();
        let receiver_config = config.clone();
        let receiver_sender = sender.clone();
        let receiver_thread = thread::Builder::new()
            .name(format!("vnet-nflog-{}", config.network_id))
            .spawn(move || {
                let result: Result<RawFd, CollectorError> = (|| {
                    enter_network_namespace(&namespace)?;
                    let fd = open_nflog_socket(receiver_config.group)?;
                    Ok(fd)
                })();
                let fd = match result {
                    Ok(fd) => {
                        receiver_running.store(true, Ordering::Release);
                        let _ = ready_tx.send(Ok(()));
                        fd
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(error.to_string()));
                        return;
                    }
                };
                receive_loop(
                    fd,
                    receiver_config,
                    receiver_sender,
                    receiver_stopping,
                    receiver_dropped,
                    receiver_suppressed,
                    rate_limiter,
                );
                receiver_running.store(false, Ordering::Release);
                // SAFETY: `fd` was returned by `socket` and this thread owns it.
                unsafe { libc::close(fd) };
            })
            .map_err(|error| CollectorError::Initialize(error.to_string()))?;

        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                stopping.store(true, Ordering::Release);
                drop(sender);
                let _ = receiver_thread.join();
                return Err(CollectorError::Initialize(error));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                stopping.store(true, Ordering::Release);
                drop(sender);
                let _ = receiver_thread.join();
                return Err(CollectorError::InitializeTimeout);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                stopping.store(true, Ordering::Release);
                drop(sender);
                let _ = receiver_thread.join();
                return Err(CollectorError::Initialize(
                    "receiver exited before reporting readiness".into(),
                ));
            }
        }

        let writer_stopping = Arc::clone(&stopping);
        let writer_dropped = Arc::clone(&dropped);
        let writer_suppressed = Arc::clone(&suppressed);
        let context = Arc::new(RwLock::new(config));
        let writer_context = Arc::clone(&context);
        let writer_thread = thread::Builder::new()
            .name("vnet-audit-writer".into())
            .spawn(move || {
                writer_loop(
                    receiver,
                    store,
                    EventContext {
                        config: writer_context,
                    },
                    writer_stopping,
                    writer_dropped,
                    writer_suppressed,
                )
            });
        let writer_thread = match writer_thread {
            Ok(thread) => thread,
            Err(error) => {
                stopping.store(true, Ordering::Release);
                drop(sender);
                let _ = receiver_thread.join();
                return Err(CollectorError::Initialize(error.to_string()));
            }
        };

        Ok(Self {
            stopping,
            running,
            sender: Some(sender),
            receiver_thread: Some(receiver_thread),
            writer_thread: Some(writer_thread),
            context,
        })
    }

    pub fn stop(&mut self) {
        self.shutdown();
    }

    /// Returns false if either worker exited unexpectedly or shutdown began.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
            && !self.stopping.load(Ordering::Acquire)
            && self
                .receiver_thread
                .as_ref()
                .is_some_and(|thread| !thread.is_finished())
            && self
                .writer_thread
                .as_ref()
                .is_some_and(|thread| !thread.is_finished())
    }

    /// Update attribution for a newly installed ruleset generation. Queued
    /// records tagged with another generation remain unattributed.
    pub fn update_context(
        &self,
        applied_revision: u64,
        enforcement_fingerprint: String,
    ) -> Result<(), CollectorError> {
        validate_context(applied_revision, &enforcement_fingerprint)?;
        let mut config = self
            .context
            .write()
            .expect("decision collector context lock poisoned");
        config.applied_revision = applied_revision;
        config.enforcement_fingerprint = enforcement_fingerprint;
        Ok(())
    }

    fn shutdown(&mut self) {
        self.stopping.store(true, Ordering::Release);
        self.sender.take();
        if let Some(thread) = self.receiver_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.writer_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for DecisionCollector {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(crate) fn validate_context(revision: u64, fingerprint: &str) -> Result<(), CollectorError> {
    if revision == 0 {
        return Err(CollectorError::Config("applied revision must be positive"));
    }
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(CollectorError::Config(
            "enforcement fingerprint must be lowercase SHA-256 hex",
        ));
    }
    Ok(())
}

pub(crate) fn validate_config(
    namespace: &str,
    config: &CollectorConfig,
) -> Result<(), CollectorError> {
    if namespace.is_empty()
        || namespace.len() > 64
        || !namespace
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(CollectorError::Config("invalid namespace name"));
    }
    if config.group == 0 || config.group > MAX_NFLOG_GROUP {
        return Err(CollectorError::Config("NFLOG group must be in 1..=32"));
    }
    validate_context(config.applied_revision, &config.enforcement_fingerprint)?;
    if config.host_id.is_empty()
        || config.network_id.is_empty()
        || config.host_id.len() > 256
        || config.network_id.len() > 256
        || config.host_id.chars().any(char::is_control)
        || config.network_id.chars().any(char::is_control)
    {
        return Err(CollectorError::Config("invalid host or network identity"));
    }
    if config.queue_capacity == 0 || config.queue_capacity > MAX_QUEUE_CAPACITY {
        return Err(CollectorError::Config(
            "queue capacity must be in 1..=65536",
        ));
    }
    if config.rate_per_second == 0
        || config.burst == 0
        || config.host_rate_per_second == 0
        || config.host_burst == 0
    {
        return Err(CollectorError::Config(
            "host and network rates and bursts must all be positive",
        ));
    }
    Ok(())
}

fn writer_loop(
    receiver: Receiver<nflog::ParsedDecision>,
    store: DecisionStore,
    context: EventContext,
    stopping: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    suppressed: Arc<AtomicU64>,
) {
    loop {
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(decision) => {
                let config = context
                    .config
                    .read()
                    .expect("decision collector context lock poisoned")
                    .clone();
                let event = event_from_decision(&decision, &config);
                if store.record(&event).is_err() {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                persist_health(&store, &dropped, &suppressed);
                if stopping.load(Ordering::Acquire) && receiver.try_recv().is_err() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    persist_health(&store, &dropped, &suppressed);
}

fn event_from_decision(
    decision: &nflog::ParsedDecision,
    config: &CollectorConfig,
) -> PolicyDecisionEvent {
    let (applied_revision, enforcement_fingerprint) =
        if decision.generation == config.applied_revision {
            (
                Some(config.applied_revision),
                Some(config.enforcement_fingerprint.clone()),
            )
        } else {
            // A queued notification may outlive a ruleset replacement.
            // Never attribute it to a generation we cannot verify.
            (None, None)
        };
    let endpoint_id = if applied_revision.is_some()
        && ((decision.reason == crate::DecisionReason::AntiSpoof
            && decision.direction == crate::Direction::Ingress)
            || (matches!(
                decision.reason,
                crate::DecisionReason::Policy | crate::DecisionReason::ReplyDenied
            ) && decision.direction == crate::Direction::Forward))
    {
        decision.endpoint_id.clone()
    } else {
        None
    };
    let attribution = if endpoint_id.is_some() {
        Attribution::Known
    } else {
        Attribution::Unknown
    };
    PolicyDecisionEvent {
        schema_version: 1,
        timestamp_micros: now_micros(),
        host_id: config.host_id.clone(),
        network_id: config.network_id.clone(),
        endpoint_id,
        direction: decision.direction.clone(),
        protocol: decision.protocol.clone(),
        verdict: decision.verdict.clone(),
        reason: decision.reason.clone(),
        policy_id: decision.policy_id.clone(),
        applied_revision,
        enforcement_fingerprint,
        attribution,
    }
}

fn persist_health(store: &DecisionStore, dropped: &AtomicU64, suppressed: &AtomicU64) {
    let dropped_count = dropped.swap(0, Ordering::AcqRel);
    if dropped_count > 0 && store.note_dropped(dropped_count).is_err() {
        dropped.fetch_add(dropped_count, Ordering::Relaxed);
    }
    let suppressed_count = suppressed.swap(0, Ordering::AcqRel);
    if suppressed_count > 0 && store.note_suppressed(suppressed_count).is_err() {
        suppressed.fetch_add(suppressed_count, Ordering::Relaxed);
    }
}

fn receive_loop(
    fd: RawFd,
    config: CollectorConfig,
    sender: SyncSender<nflog::ParsedDecision>,
    stopping: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    suppressed: Arc<AtomicU64>,
    limiter: SharedRateLimit,
) {
    let mut buffer = vec![0u8; nflog::MAX_NFLOG_DATAGRAM];
    while !stopping.load(Ordering::Acquire) {
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll_fd points to a valid one-element pollfd array.
        let result = unsafe { libc::poll(&mut poll_fd, 1, 100) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            dropped.fetch_add(1, Ordering::Relaxed);
            break;
        }
        if result == 0 {
            continue;
        }
        if poll_fd.revents & libc::POLLIN == 0 {
            if poll_fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                dropped.fetch_add(1, Ordering::Relaxed);
                break;
            }
            continue;
        }
        // SAFETY: buffer is writable and has exactly buffer.len() bytes.
        let received = unsafe {
            libc::recv(
                fd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted
                || error.kind() == io::ErrorKind::WouldBlock
            {
                continue;
            }
            dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let received = received as usize;
        if received > buffer.len() {
            dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let decision = match nflog::parse_nflog_v1(&buffer[..received]) {
            Ok(decision) if decision.group == config.group => decision,
            Ok(_) | Err(_) => {
                dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        if !limiter.try_take(&config.network_id) {
            suppressed.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        match sender.try_send(decision) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => break,
        }
    }
}

fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros()
        .min(i64::MAX as u128) as i64
}

#[cfg(target_os = "linux")]
fn enter_network_namespace(namespace: &str) -> Result<(), CollectorError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    let directory = PathBuf::from("/run/netns");
    let directory_metadata =
        std::fs::symlink_metadata(&directory).map_err(CollectorError::Namespace)?;
    if !directory_metadata.is_dir()
        || directory_metadata.uid() != 0
        || directory_metadata.mode() & 0o022 != 0
    {
        return Err(CollectorError::Config(
            "network namespace directory is not root-owned and trusted",
        ));
    }
    let path = directory.join(namespace);
    let metadata = std::fs::symlink_metadata(&path).map_err(CollectorError::Namespace)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        return Err(CollectorError::Config(
            "network namespace path must be a root-owned regular mounted namespace",
        ));
    }
    let file = std::fs::File::open(path).map_err(CollectorError::Namespace)?;
    // SAFETY: the namespace descriptor is valid for the duration of setns.
    if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(CollectorError::Namespace(io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn enter_network_namespace(_: &str) -> Result<(), CollectorError> {
    Err(CollectorError::Config(
        "NFLOG capture requires Linux networking support",
    ))
}

#[cfg(target_os = "linux")]
fn open_nflog_socket(group: u16) -> Result<RawFd, CollectorError> {
    // SAFETY: socket is called with Linux netlink family/protocol constants.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(CollectorError::Socket(io::Error::last_os_error()));
    }
    let result = (|| {
        let receive_buffer = SOCKET_RCVBUF_BYTES;
        // SAFETY: receive_buffer points to a valid i32 option value.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&receive_buffer as *const i32).cast(),
                std::mem::size_of_val(&receive_buffer) as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // Let the kernel assign the port ID to this socket. A process can own
        // several Netlink sockets (including from different threads), so its
        // PID is not a reliable socket identity.
        // SAFETY: sockaddr_nl is a C ABI struct initialized with valid fields.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        address.nl_pid = 0;
        address.nl_groups = 0;
        if unsafe {
            libc::bind(
                fd,
                (&address as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: address is writable and its length is initialized for the
        // sockaddr_nl ABI. getsockname returns the port ID assigned by bind.
        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut local_len = std::mem::size_of_val(&local) as libc::socklen_t;
        if unsafe {
            libc::getsockname(
                fd,
                (&mut local as *mut libc::sockaddr_nl).cast(),
                &mut local_len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if local.nl_family as i32 != libc::AF_NETLINK || local.nl_pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel returned an invalid Netlink socket port ID",
            ));
        }
        let port_id = local.nl_pid;
        let mut sequence = 1u32;
        send_config(
            fd,
            port_id,
            group,
            &mut sequence,
            NFULA_CFG_CMD,
            // `struct nfulnl_msg_config_cmd` is a single `u8` in the Linux UAPI.
            &[NFULNL_CFG_CMD_BIND],
        )?;
        send_config(
            fd,
            port_id,
            group,
            &mut sequence,
            NFULA_CFG_MODE,
            // `struct nfulnl_msg_config_mode` is packed as be32, u8, u8 pad.
            &[0, 0, 0, 0, NFULNL_COPY_NONE, 0],
        )?;
        Ok(())
    })();
    if let Err(error) = result {
        // SAFETY: this function owns fd and no thread has received it yet.
        unsafe { libc::close(fd) };
        return Err(CollectorError::Socket(error));
    }
    Ok(fd)
}

#[cfg(not(target_os = "linux"))]
fn open_nflog_socket(_: u16) -> Result<RawFd, CollectorError> {
    Err(CollectorError::Config(
        "NFLOG capture requires Linux networking support",
    ))
}

#[cfg(target_os = "linux")]
fn send_config(
    fd: RawFd,
    port_id: u32,
    group: u16,
    sequence: &mut u32,
    attribute: u16,
    value: &[u8],
) -> io::Result<()> {
    let attr_len = 4 + value.len();
    let message_len = 16 + 4 + 4 + value.len();
    let mut message = Vec::with_capacity(message_len + 3);
    message.extend_from_slice(&(message_len as u32).to_ne_bytes());
    message.extend_from_slice(&NFULNL_MSG_CONFIG.to_ne_bytes());
    message.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    // Netlink port ID is supplied by the socket bind above.
    message.extend_from_slice(&port_id.to_ne_bytes());
    // nfgenmsg: AF_UNSPEC, NFNETLINK_V0, host-order big-endian group.
    message.push(libc::AF_UNSPEC as u8);
    message.push(0);
    message.extend_from_slice(&group.to_be_bytes());
    message.extend_from_slice(&(attr_len as u16).to_ne_bytes());
    message.extend_from_slice(&attribute.to_ne_bytes());
    message.extend_from_slice(value);
    while message.len() % 4 != 0 {
        message.push(0);
    }
    // SAFETY: sockaddr_nl is a C ABI struct initialized with valid fields.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    kernel.nl_pid = 0;
    kernel.nl_groups = 0;
    // SAFETY: message and address are readable buffers for sendto.
    let sent = unsafe {
        libc::sendto(
            fd,
            message.as_ptr().cast(),
            message.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&kernel) as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != message.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short netlink send",
        ));
    }
    wait_ack(fd, *sequence)?;
    *sequence = sequence.saturating_add(1);
    Ok(())
}

#[cfg(target_os = "linux")]
fn wait_ack(fd: RawFd, sequence: u32) -> io::Result<()> {
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll_fd points to one valid pollfd.
    let ready = unsafe { libc::poll(&mut poll_fd, 1, 2_000) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    if ready == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out waiting for NFLOG configuration acknowledgement",
        ));
    }
    let mut buffer = [0u8; 4096];
    // SAFETY: buffer is writable and sized correctly.
    let received = unsafe {
        libc::recv(
            fd,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_TRUNC,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received as usize > buffer.len() || received < 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid netlink ACK",
        ));
    }
    let len = u32::from_ne_bytes(buffer[0..4].try_into().unwrap()) as usize;
    let kind = u16::from_ne_bytes(buffer[4..6].try_into().unwrap());
    let ack_sequence = u32::from_ne_bytes(buffer[8..12].try_into().unwrap());
    let error = i32::from_ne_bytes(buffer[16..20].try_into().unwrap());
    if len < 20 || len > received as usize || kind != NLMSG_ERROR || ack_sequence != sequence {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid netlink ACK",
        ));
    }
    if error != 0 {
        return Err(io::Error::from_raw_os_error(-error));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DecisionReason, Direction, PolicyId, Protocol, Retention, Verdict};

    fn config() -> CollectorConfig {
        CollectorConfig {
            group: 16,
            host_id: "host-a".into(),
            network_id: "blue".into(),
            applied_revision: 7,
            enforcement_fingerprint: "a".repeat(64),
            queue_capacity: 8,
            rate_per_second: 10,
            burst: 10,
            ..CollectorConfig::default()
        }
    }

    #[test]
    fn rejects_invalid_start_config_before_namespace_operations() {
        let mut value = config();
        value.group = 0;
        assert!(matches!(
            validate_config("vnet-r-blue", &value),
            Err(CollectorError::Config(_))
        ));
    }

    #[test]
    fn rejects_nonpositive_host_and_network_rate_limits() {
        let mut value = config();
        value.host_rate_per_second = 0;
        assert!(matches!(
            validate_config("vnet-r-blue", &value),
            Err(CollectorError::Config(_))
        ));

        let mut value = config();
        value.burst = 0;
        assert!(matches!(
            validate_config("vnet-r-blue", &value),
            Err(CollectorError::Config(_))
        ));
    }

    #[test]
    fn invalid_config_fails_before_namespace_lookup_or_socket_creation() {
        let mut value = config();
        value.enforcement_fingerprint = "not-a-fingerprint".into();
        let store = DecisionStore::open_in_memory(Retention::default()).unwrap();
        assert!(matches!(
            DecisionCollector::start_in_network_namespace(
                "namespace-that-does-not-exist",
                store,
                value
            ),
            Err(CollectorError::Config(_))
        ));
    }

    #[test]
    fn rate_limiter_suppresses_after_burst() {
        let directory =
            std::env::temp_dir().join(format!("vnet-audit-rate-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("state");
        let _ = std::fs::remove_file(&path);
        let limiter = SharedRateLimit::new(&path, 10, 10, 1, 2, MAX_RATE_LIMIT_NETWORKS).unwrap();
        assert!(limiter.try_take("network-a"));
        assert!(limiter.try_take("network-a"));
        assert!(!limiter.try_take("network-a"));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn generation_event_mapping_never_guesses_revision() {
        let config = config();
        let decision = nflog::ParsedDecision {
            endpoint_id: Some("0123456789abcdef0123456789abcdef".into()),
            group: config.group,
            generation: config.applied_revision + 1,
            direction: Direction::Ingress,
            verdict: Verdict::Deny,
            reason: DecisionReason::Policy,
            policy_id: PolicyId::new("00000000000000000000000000000001").unwrap(),
            family: nflog::AddressFamily::Ipv4,
            protocol: Protocol::Other,
        };
        let event = event_from_decision(&decision, &config);
        assert_eq!(event.applied_revision, None);
        assert_eq!(event.enforcement_fingerprint, None);
        assert_eq!(event.attribution, Attribution::Unknown);
        assert_eq!(event.direction, Direction::Ingress);
    }

    #[test]
    fn exact_generation_keeps_its_revision_and_fingerprint() {
        let config = config();
        let decision = nflog::ParsedDecision {
            endpoint_id: None,
            group: config.group,
            generation: config.applied_revision,
            direction: Direction::Forward,
            verdict: Verdict::Allow,
            reason: DecisionReason::Policy,
            policy_id: PolicyId::new("00000000000000000000000000000002").unwrap(),
            family: nflog::AddressFamily::Ipv4,
            protocol: Protocol::Other,
        };
        let event = event_from_decision(&decision, &config);
        assert_eq!(event.applied_revision, Some(config.applied_revision));
        assert_eq!(
            event.enforcement_fingerprint.as_deref(),
            Some(config.enforcement_fingerprint.as_str())
        );
        assert_eq!(event.attribution, Attribution::Unknown);
    }

    #[test]
    fn exact_anti_spoof_identity_tracks_replacement_and_rejects_queued_old_generation() {
        let mut config = config();
        let mut decision = nflog::ParsedDecision {
            endpoint_id: Some("0123456789abcdef0123456789abcdef".into()),
            group: config.group,
            generation: config.applied_revision,
            direction: Direction::Ingress,
            verdict: Verdict::Deny,
            reason: DecisionReason::AntiSpoof,
            policy_id: PolicyId::new("00000000000000000000000000000000").unwrap(),
            family: nflog::AddressFamily::Ipv4,
            protocol: Protocol::Other,
        };
        let exact = event_from_decision(&decision, &config);
        assert_eq!(exact.endpoint_id, decision.endpoint_id);
        assert_eq!(exact.attribution, Attribution::Known);
        exact.validate().unwrap();

        config.applied_revision += 1;
        let stale = event_from_decision(&decision, &config);
        assert_eq!(stale.endpoint_id, None);
        assert_eq!(stale.attribution, Attribution::Unknown);
        assert_eq!(stale.applied_revision, None);

        decision.generation = config.applied_revision;
        decision.endpoint_id = Some("fedcba9876543210fedcba9876543210".into());
        let replacement = event_from_decision(&decision, &config);
        assert_eq!(replacement.endpoint_id, decision.endpoint_id);
        assert_ne!(replacement.endpoint_id, exact.endpoint_id);
        assert_eq!(replacement.attribution, Attribution::Known);
        replacement.validate().unwrap();

        decision.reason = DecisionReason::DefaultDeny;
        decision.direction = Direction::Forward;
        let ordinary = event_from_decision(&decision, &config);
        assert_eq!(ordinary.endpoint_id, None);
        assert_eq!(ordinary.attribution, Attribution::Unknown);
    }

    #[test]
    fn queued_local_subnet_flows_lose_identity_after_same_address_replacement() {
        for verdict in [Verdict::Allow, Verdict::Deny] {
            let mut config = config();
            let queued = nflog::ParsedDecision {
                endpoint_id: Some("1".repeat(32)),
                group: config.group,
                generation: config.applied_revision,
                direction: Direction::Forward,
                verdict,
                reason: DecisionReason::Policy,
                policy_id: PolicyId::new("a".repeat(32)).unwrap(),
                family: nflog::AddressFamily::Ipv4,
                protocol: Protocol::Other,
            };
            config.applied_revision += 1;
            // A same-address replacement retains the policy and enforcement
            // fingerprint. Only the listener generation and endpoint ID change.
            let current = nflog::ParsedDecision {
                generation: config.applied_revision,
                endpoint_id: Some("2".repeat(32)),
                ..queued.clone()
            };
            let fresh = event_from_decision(&current, &config);
            assert_eq!(fresh.endpoint_id, current.endpoint_id);
            let late = event_from_decision(&queued, &config);
            assert_eq!(late.endpoint_id, None);
            assert_eq!(late.attribution, Attribution::Unknown);
            assert_eq!(late.enforcement_fingerprint, None);
        }
    }

    #[test]
    fn selected_flow_identity_is_current_and_is_not_assumed_to_be_packet_origin() {
        for reason in [DecisionReason::Policy, DecisionReason::ReplyDenied] {
            let mut config = config();
            let mut decision = nflog::ParsedDecision {
                endpoint_id: Some("0123456789abcdef0123456789abcdef".into()),
                group: config.group,
                generation: config.applied_revision,
                direction: Direction::Forward,
                verdict: Verdict::Deny,
                reason,
                policy_id: PolicyId::new("00000000000000000000000000000001").unwrap(),
                family: nflog::AddressFamily::Ipv6,
                protocol: Protocol::Other,
            };
            let event = event_from_decision(&decision, &config);
            assert_eq!(event.attribution, Attribution::Known);
            assert_eq!(event.endpoint_id, decision.endpoint_id);
            event.validate().unwrap();
            let encoded = serde_json::to_value(&event).unwrap();
            for field in [
                "source_ip",
                "destination_ip",
                "source_port",
                "destination_port",
                "payload",
                "ifindex",
            ] {
                assert!(encoded.get(field).is_none());
            }
            config.applied_revision += 1;
            let stale = event_from_decision(&decision, &config);
            assert_eq!(stale.attribution, Attribution::Unknown);
            assert_eq!(stale.endpoint_id, None);
            decision.generation = config.applied_revision;
            decision.endpoint_id = Some("fedcba9876543210fedcba9876543210".into());
            assert_eq!(
                event_from_decision(&decision, &config).endpoint_id,
                decision.endpoint_id
            );
            decision.endpoint_id = None;
            assert_eq!(
                event_from_decision(&decision, &config).attribution,
                Attribution::Unknown
            );
        }
    }
}
