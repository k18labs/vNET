//! One DNS owner per router. Call discovery while holding the network writer lock.
use super::{
    DataplaneError,
    dns_control::{self, ControlEndpoint, Identity, ListenerScope, Owner},
};
use std::{
    collections::HashMap,
    fs, io,
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::{
        Arc, LazyLock, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
use tokio::{
    net::UnixStream,
    sync::{mpsc as channel, oneshot},
};
use vnet_dns::{
    AuthoritativeServer, DNS_CONTROL_VERSION, DnsControlOperation, DnsControlRequest,
    DnsControlResult, Registry, RegistrySnapshot, ValidatedDnsControlOperation as Operation,
};

fn dns_error(error: impl std::fmt::Display) -> DataplaneError {
    DataplaneError::Dns(error.to_string())
}

fn request(network: &str, operation: DnsControlOperation) -> DnsControlRequest {
    static SERIAL: AtomicU64 = AtomicU64::new(1);
    DnsControlRequest {
        version: DNS_CONTROL_VERSION,
        request_id: SERIAL.fetch_add(1, Ordering::Relaxed),
        network: network.to_owned(),
        operation,
    }
}

pub(super) struct Replacement {
    registry: Registry,
    request: DnsControlRequest,
}

impl Replacement {
    /// Build both representations, including the wire-size check, before router mutation.
    pub(super) fn new(snapshot: RegistrySnapshot) -> Result<Self, DataplaneError> {
        let registry = Registry::from_snapshot(&snapshot).map_err(dns_error)?;
        let network = snapshot.network.clone();
        let request = request(&network, DnsControlOperation::Replace(snapshot));
        dns_control::validate_frame_size(&request).map_err(dns_error)?;
        Ok(Self { registry, request })
    }
}

type LocalReply = oneshot::Sender<Result<(), String>>;

#[derive(Clone)]
struct LocalOwner {
    scope: ListenerScope,
    socket: Identity,
    commands: channel::Sender<(Operation, LocalReply)>,
}

static LOCAL: LazyLock<Mutex<HashMap<String, LocalOwner>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

impl LocalOwner {
    async fn apply(&self, operation: Operation) -> Result<(), DataplaneError> {
        let (tx, rx) = oneshot::channel();
        tokio::time::timeout(Duration::from_secs(3), async {
            self.commands
                .send((operation, tx))
                .await
                .map_err(dns_error)?;
            rx.await.map_err(dns_error)?.map_err(dns_error)
        })
        .await
        .map_err(|_| dns_error("local DNS owner timed out; outcome unknown"))?
    }
}

enum Reply {
    Local(LocalReply),
    Remote(UnixStream, DnsControlRequest),
}

impl Reply {
    async fn send(self, result: Result<DnsControlResult, String>) {
        match self {
            Self::Local(reply) => {
                let _ = reply.send(result.map(|_| ()));
            }
            Self::Remote(mut stream, request) => {
                let result =
                    result.unwrap_or_else(|message| DnsControlResult::Rejected { message });
                let _ = dns_control::respond(&mut stream, &request, result).await;
            }
        }
    }
}

// Cancel-safe across control requests. Clear a finished task immediately after
// joining it, then retry binding both sockets while retaining the old registry.
async fn supervise(
    server: &mut Option<AuthoritativeServer>,
    retries: &mut tokio::time::Interval,
    bind: SocketAddr,
    registry: &Arc<RwLock<Registry>>,
    network: &str,
) {
    if let Some(live) = server {
        live.wait_for_exit().await;
        *server = None;
    } else {
        retries.tick().await;
        *server = AuthoritativeServer::bind(bind, Arc::clone(registry), network)
            .await
            .ok();
    }
}

async fn serve(
    endpoint: ControlEndpoint,
    network: String,
    bind: SocketAddr,
    registry: Registry,
    ready: &mpsc::SyncSender<Result<(), String>>,
) -> Result<(), String> {
    let registry = Arc::new(RwLock::new(registry));
    let server = AuthoritativeServer::bind(bind, Arc::clone(&registry), &network)
        .await
        .map_err(|e| e.to_string())?;
    serve_owner(endpoint, network, registry, server, ready).await
}

async fn serve_owner(
    endpoint: ControlEndpoint,
    network: String,
    registry: Arc<RwLock<Registry>>,
    server: AuthoritativeServer,
    ready: &mpsc::SyncSender<Result<(), String>>,
) -> Result<(), String> {
    let scope =
        Identity::from(&fs::metadata("/proc/thread-self/ns/net").map_err(|e| e.to_string())?);
    let bind = server.local_addr();
    let mut server = Some(server);
    let mut retries = tokio::time::interval(Duration::from_millis(100));
    retries.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let (listener, socket) = endpoint.bind().map_err(|e| e.to_string())?;
    let (commands, mut local) = channel::channel(1);
    LOCAL.lock().expect("DNS owner map poisoned").insert(
        network.clone(),
        LocalOwner {
            scope: ListenerScope::new(scope, bind),
            socket,
            commands,
        },
    );
    let mut stop_reply = None;
    if ready.send(Ok(())).is_ok() {
        loop {
            let (operation, reply) = tokio::select! {
                biased;
                () = supervise(&mut server, &mut retries, bind, &registry, &network) => continue,
                Some((operation, reply)) = local.recv() => (operation, Reply::Local(reply)),
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let Ok((request, operation)) = endpoint.receive_request(&mut stream, &network).await else { continue };
                    (operation, Reply::Remote(stream, request))
                }
            };
            // A control request can arrive while the UDP/TCP task is down.
            if !matches!(operation, Operation::Stop)
                && !server.as_ref().is_some_and(AuthoritativeServer::is_running)
            {
                reply
                    .send(Err("DNS listeners are unavailable".into()))
                    .await;
                continue;
            }
            match operation {
                Operation::Probe => reply.send(Ok(DnsControlResult::Ready)).await,
                Operation::Replace(candidate) => {
                    let result = registry
                        .write()
                        .map(|mut live| {
                            if let Some(server) = server.as_ref() {
                                server.invalidate_cache();
                            }
                            *live = candidate;
                            DnsControlResult::Applied
                        })
                        .map_err(|_| "DNS registry lock poisoned".to_owned());
                    reply.send(result).await;
                }
                Operation::Stop => {
                    stop_reply = Some(reply);
                    break;
                }
            }
        }
    }
    if let Some(server) = server {
        server.shutdown().await;
    }
    LOCAL
        .lock()
        .expect("DNS owner map poisoned")
        .remove(&network);
    // Keep the control listener live until unlink so discovery cannot retire
    // its inode during shutdown. An unlink failure leaves stop unconfirmed.
    endpoint.unlink(socket).map_err(|e| e.to_string())?;
    drop(listener);
    if let Some(reply) = stop_reply {
        reply.send(Ok(DnsControlResult::Stopped)).await;
    }
    Ok(())
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn start(
    endpoint: ControlEndpoint,
    router: &str,
    network: &str,
    bind: SocketAddr,
    registry: Registry,
) -> Result<(), DataplaneError> {
    let namespace = fs::File::open(format!("/run/netns/{router}")).map_err(dns_error)?;
    let (ready, rx) = mpsc::sync_channel(0);
    let network = network.to_owned();
    let thread = thread::Builder::new()
        .name(format!("vnet-dns-{network}"))
        .spawn(move || {
            let result = (|| {
                // SAFETY: this dedicated owner thread never returns to a shared runtime.
                if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error().to_string());
                }
                runtime()
                    .map_err(|e| e.to_string())?
                    .block_on(serve(endpoint, network, bind, registry, &ready))
            })();
            if let Err(error) = result {
                let _ = ready.send(Err(error));
            }
        })
        .map_err(dns_error)?;
    let result = rx.recv_timeout(Duration::from_secs(5));
    drop(rx);
    let error = match result {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(error)) => error,
        Err(error) => format!("DNS owner startup failed: {error}"),
    };
    let _ = thread.join();
    Err(dns_error(error))
}

async fn coordinate(
    endpoint: ControlEndpoint,
    network: &str,
    desired: Option<(&str, SocketAddr, Replacement)>,
) -> Result<(), DataplaneError> {
    let local = LOCAL
        .lock()
        .expect("DNS owner map poisoned")
        .get(network)
        .cloned();
    if let Some(local) = local {
        let same_namespace = endpoint
            .matches_owner(local.scope, local.socket)
            .map_err(dns_error)?;
        if same_namespace && let Some((_, _, replacement)) = desired {
            return local.apply(Operation::Replace(replacement.registry)).await;
        }
        local.apply(Operation::Stop).await?;
    }
    match endpoint.connect().await.map_err(dns_error)? {
        Owner::Connected(stream) => {
            let req = desired
                .map(|(_, _, replacement)| replacement.request)
                .unwrap_or_else(|| request(network, DnsControlOperation::Stop));
            return dns_control::send(stream, &req).await.map_err(dns_error);
        }
        Owner::Previous(old) => old
            .stop(
                network,
                request(network, DnsControlOperation::Stop).request_id,
            )
            .await
            .map_err(dns_error)?,
        Owner::Stale(inode) => endpoint.unlink(inode).map_err(dns_error)?,
        Owner::Missing => return activate(endpoint, network, desired),
    }
    if !matches!(endpoint.connect().await.map_err(dns_error)?, Owner::Missing) {
        return Err(dns_error(
            "DNS control socket still present after retirement",
        ));
    }
    activate(endpoint, network, desired)
}

fn activate(
    endpoint: ControlEndpoint,
    network: &str,
    desired: Option<(&str, SocketAddr, Replacement)>,
) -> Result<(), DataplaneError> {
    match desired {
        Some((router, bind, replacement)) => {
            start(endpoint, router, network, bind, replacement.registry)
        }
        None => Ok(()),
    }
}

// The public dataplane API is synchronous, including when called by a Tokio
// service. Drive control I/O on a separate host-namespace thread in both cases.
fn run(
    endpoint: ControlEndpoint,
    network: &str,
    desired: Option<(&str, SocketAddr, Replacement)>,
) -> Result<(), DataplaneError> {
    thread::scope(|scope| {
        scope
            .spawn(move || {
                runtime()
                    .map_err(dns_error)?
                    .block_on(coordinate(endpoint, network, desired))
            })
            .join()
            .map_err(|_| dns_error("DNS coordination thread panicked"))?
    })
}

/// Read-only probe. Missing or incompatible owners require the guarded full
/// reconcile, which disables forwarding before attempting recovery.
pub(super) fn ready(network: &str, bind: SocketAddr) -> Result<bool, DataplaneError> {
    let endpoint = ControlEndpoint::for_network(network, bind).map_err(dns_error)?;
    thread::scope(|scope| {
        scope
            .spawn(move || {
                runtime().map_err(dns_error)?.block_on(async {
                    let local = LOCAL
                        .lock()
                        .expect("DNS owner map poisoned")
                        .get(network)
                        .cloned();
                    if let Some(local) = local {
                        if !endpoint
                            .matches_owner(local.scope, local.socket)
                            .map_err(dns_error)?
                        {
                            return Ok(false);
                        }
                        local.apply(Operation::Probe).await?;
                        return Ok(true);
                    }
                    if let Owner::Connected(stream) = endpoint.connect().await.map_err(dns_error)? {
                        dns_control::send(stream, &request(network, DnsControlOperation::Probe))
                            .await
                            .map_err(dns_error)?;
                        return Ok(true);
                    }
                    Ok(false)
                })
            })
            .join()
            .map_err(|_| dns_error("DNS probe thread panicked"))?
    })
}

pub(super) fn replace(
    network: &str,
    router: &str,
    bind: SocketAddr,
    desired: Replacement,
) -> Result<(), DataplaneError> {
    run(
        ControlEndpoint::for_network(network, bind).map_err(dns_error)?,
        network,
        Some((router, bind, desired)),
    )
}

pub(super) fn stop(network: &str) -> Result<(), DataplaneError> {
    run(
        ControlEndpoint::for_stop(network).map_err(dns_error)?,
        network,
        None,
    )
}

pub(crate) fn owns(network: &str) -> bool {
    LOCAL.lock().unwrap().contains_key(network)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vnet_dns::{ForwardingPolicy, Fqdn};

    #[tokio::test]
    async fn terminated_listener_rejects_replace_until_both_sockets_rebind() {
        use std::os::unix::fs::MetadataExt;
        let path = std::env::temp_dir().join(format!("vnet-dns-supervise-{}", std::process::id()));
        let endpoint = ControlEndpoint::in_directory(
            &path,
            "health",
            fs::metadata("/proc/self").unwrap().uid(),
        )
        .unwrap();
        let mut registry = Registry::new();
        registry
            .add_network(
                "health",
                Fqdn::parse("test.internal.").unwrap(),
                ForwardingPolicy::Disabled,
            )
            .unwrap();
        let replacement = request(
            "health",
            DnsControlOperation::Replace(registry.snapshot_for("health").unwrap()),
        );
        let registry = Arc::new(RwLock::new(registry));
        let mut original = AuthoritativeServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            "health",
        )
        .await
        .unwrap();
        let addr = original.local_addr();
        original.request_shutdown();
        original.wait_for_exit().await;
        // Hold the TCP port to force the first attempts to rebind to fail.
        let occupied = tokio::net::TcpListener::bind(addr).await.unwrap();
        let (ready, _rx) = mpsc::sync_channel(1);
        let control = endpoint.clone();
        let owner = tokio::spawn(async move {
            serve_owner(control, "health".into(), registry, original, &ready)
                .await
                .unwrap();
        });
        tokio::task::yield_now().await;
        async fn send_to_owner(
            endpoint: &ControlEndpoint,
            req: &DnsControlRequest,
        ) -> Result<(), dns_control::ControlError> {
            let Owner::Connected(stream) = endpoint.connect().await? else {
                panic!("missing owner");
            };
            dns_control::send(stream, req).await
        }

        assert!(matches!(
            send_to_owner(&endpoint, &request("health", DnsControlOperation::Probe)).await,
            Err(dns_control::ControlError::Rejected(_))
        ));
        assert!(
            matches!(send_to_owner(&endpoint, &replacement).await, Err(dns_control::ControlError::Rejected(message)) if message.contains("unavailable"))
        );
        drop(occupied);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match send_to_owner(&endpoint, &replacement).await {
                    Ok(()) => break,
                    Err(dns_control::ControlError::Rejected(_)) => {
                        tokio::time::sleep(Duration::from_millis(20)).await
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        })
        .await
        .unwrap();
        assert!(tokio::net::UdpSocket::bind(addr).await.is_err());
        tokio::net::TcpStream::connect(addr).await.unwrap();
        send_to_owner(&endpoint, &request("health", DnsControlOperation::Stop))
            .await
            .unwrap();
        owner.await.unwrap();
        fs::remove_dir(path).unwrap();
    }
}
