//! One acknowledged DNS control operation per Unix stream. Each sender closes
//! its write half after its frame, allowing the recipient to detect trailing bytes.
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};
use vnet_dns::{
    DNS_CONTROL_VERSION, DnsControlError, DnsControlOperation, DnsControlRequest,
    DnsControlResponse, DnsControlResult, ValidatedDnsControlOperation,
};

const RUNTIME: &str = "/run/vnet-dns-control";
const MAX_FRAME: usize = 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(3);

#[derive(Debug, thiserror::Error)]
pub(super) enum ControlError {
    #[error("DNS control I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("invalid DNS control frame: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid DNS control message: {0}")]
    Protocol(#[from] DnsControlError),
    #[error("DNS control operation timed out; its outcome may be unknown")]
    Timeout,
    #[error("DNS control acknowledgment failed; the operation outcome is unknown: {0}")]
    Unconfirmed(Box<ControlError>),
    #[error("DNS owner rejected update: {0}")]
    Rejected(String),
    #[error("DNS control peer belongs to a different router namespace")]
    NamespaceMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    device: u64,
    inode: u64,
}

impl From<&fs::Metadata> for Identity {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

fn current_namespace_identity() -> io::Result<Identity> {
    // /proc/1/ns/net is ptrace-gated on Linux even when the caller has
    // CAP_NET_ADMIN. The agent intentionally lacks CAP_SYS_PTRACE; identify
    // the namespace in which this host-side dataplane process is running.
    fs::metadata("/proc/thread-self/ns/net").map(|metadata| Identity::from(&metadata))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ListenerScope {
    namespace: Identity,
    family: u8,
}

impl ListenerScope {
    pub(super) fn new(namespace: Identity, bind: std::net::SocketAddr) -> Self {
        Self {
            namespace,
            family: if bind.is_ipv4() { 4 } else { 6 },
        }
    }
}

pub(super) enum Owner {
    Missing,
    Stale(Identity),
    Connected(UnixStream),
    Previous(PreviousOwner),
}

/// An authenticated live owner left in a prior namespace can only be stopped.
pub(super) struct PreviousOwner {
    stream: UnixStream,
}

impl PreviousOwner {
    pub(super) async fn stop(self, network: &str, request_id: u64) -> Result<(), ControlError> {
        send(
            self.stream,
            &DnsControlRequest {
                version: DNS_CONTROL_VERSION,
                request_id,
                network: network.into(),
                operation: DnsControlOperation::Stop,
            },
        )
        .await
    }
}

#[derive(Clone)]
pub(super) struct ControlEndpoint {
    path: PathBuf,
    uid: u32,
    scope: Option<ListenerScope>,
    host: Identity,
}

impl ControlEndpoint {
    /// Construct under the router writer lock, after creating the router namespace.
    pub(super) fn for_network(network: &str, bind: std::net::SocketAddr) -> io::Result<Self> {
        let name = crate::linux::router_namespace_name(network);
        let scope = Identity::from(&fs::metadata(Path::new("/run/netns").join(&name))?);
        Self::new(
            Path::new(RUNTIME),
            &name,
            0,
            Some(ListenerScope::new(scope, bind)),
            current_namespace_identity()?,
        )
    }

    /// Discover an owner for teardown even after its router mount disappeared.
    /// Without the current namespace identity only a stop operation is available.
    pub(super) fn for_stop(network: &str) -> io::Result<Self> {
        Self::stop_in(
            Path::new(RUNTIME),
            &crate::linux::router_namespace_name(network),
            0,
            current_namespace_identity()?,
        )
    }

    fn stop_in(directory: &Path, name: &str, uid: u32, host: Identity) -> io::Result<Self> {
        Self::new(directory, name, uid, None, host)
    }

    #[cfg(test)]
    pub(super) fn in_directory(directory: &Path, name: &str, uid: u32) -> io::Result<Self> {
        Self::new(
            directory,
            name,
            uid,
            Some(ListenerScope {
                namespace: Identity::from(&fs::metadata("/proc/thread-self/ns/net")?),
                family: 4,
            }),
            Identity::from(&fs::metadata("/proc/self/ns/net")?),
        )
    }

    fn new(
        directory: &Path,
        hashed_name: &str,
        uid: u32,
        scope: Option<ListenerScope>,
        host: Identity,
    ) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(directory) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let endpoint = Self {
            path: directory.join(format!("{hashed_name}.sock")),
            uid,
            scope,
            host,
        };
        endpoint.check_directory()?;
        Ok(endpoint)
    }

    fn check_directory(&self) -> io::Result<()> {
        let st = fs::symlink_metadata(self.path.parent().expect("socket path has a parent"))?;
        if !st.is_dir() || st.uid() != self.uid || st.mode() & 0o7777 != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted DNS control directory",
            ));
        }
        Ok(())
    }

    pub(super) fn matches_owner(&self, scope: ListenerScope, socket: Identity) -> io::Result<bool> {
        let node = self.owned_socket()?;
        if Identity::from(&node) != socket || node.mode() & 0o7777 != 0o600 {
            return Err(io::Error::other("DNS control socket changed"));
        }
        Ok(self.scope == Some(scope))
    }

    fn owned_socket(&self) -> io::Result<fs::Metadata> {
        let st = fs::symlink_metadata(&self.path)?;
        if !st.file_type().is_socket() || st.uid() != self.uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted DNS control socket",
            ));
        }
        Ok(st)
    }

    /// Bind on the dedicated DNS thread after setns, while startup is serialized.
    pub(super) fn bind(&self) -> Result<(UnixListener, Identity), ControlError> {
        self.check_directory()?;
        if self.scope.map(|scope| scope.namespace)
            != Some(Identity::from(&fs::metadata("/proc/thread-self/ns/net")?))
        {
            return Err(ControlError::NamespaceMismatch);
        }
        let listener = UnixListener::bind(&self.path)?;
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
        Ok((listener, Identity::from(&self.owned_socket()?)))
    }

    fn check_peer(&self, stream: &UnixStream) -> io::Result<()> {
        let cred = stream.peer_cred()?;
        let denied = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted DNS control peer",
            )
        };
        if cred.uid() != self.uid {
            return Err(denied());
        }
        let pid = cred.pid().filter(|p| *p > 0).ok_or_else(denied)?;
        let peer = peer_pidfd(stream).map_err(|error| {
            if error.raw_os_error() == Some(libc::ENOPROTOOPT) {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "cross-process DNS requires SO_PEERPIDFD",
                )
            } else {
                error
            }
        })?;
        // A DNS thread is pinned to the router. Its process leader and all
        // management clients belong to the host network namespace.
        let net = fs::metadata(format!("/proc/{pid}/ns/net"))?;
        if Identity::from(&net) != self.host {
            return Err(denied());
        }
        // A readable pidfd indicates that the actual socket peer has exited.
        // Reject a procfs lookup that might now refer to a recycled numeric PID.
        let mut poll = libc::pollfd {
            fd: peer.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll is a live, writable pollfd and the OwnedFd stays open.
        let status = unsafe { libc::poll(&mut poll, 1, 0) };
        if status < 0 {
            return Err(io::Error::last_os_error());
        }
        if status > 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted DNS control peer",
            ));
        }
        Ok(())
    }

    /// Send the namespace greeting before receiving the operation.
    async fn announce(&self, stream: &mut UnixStream) -> Result<(), ControlError> {
        self.check_peer(stream)?;
        let scope = self.scope.ok_or(ControlError::NamespaceMismatch)?;
        timeout(DEADLINE, async {
            stream.write_u64(scope.namespace.device).await?;
            stream.write_u64(scope.namespace.inode).await?;
            stream.write_u8(scope.family).await
        })
        .await
        .map_err(|_| ControlError::Timeout)??;
        Ok(())
    }

    pub(super) async fn receive_request(
        &self,
        stream: &mut UnixStream,
        network: &str,
    ) -> Result<(DnsControlRequest, ValidatedDnsControlOperation), ControlError> {
        self.announce(stream).await?;
        receive(stream, network).await
    }

    pub(super) async fn connect(&self) -> Result<Owner, ControlError> {
        self.check_directory()?;
        let node = match self.owned_socket() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Owner::Missing),
            other => other?,
        };
        timeout(DEADLINE, async {
            let mut stream = match UnixStream::connect(&self.path).await {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    // The owner can die between bind and chmod. Only a refused
                    // socket in the trusted directory may be retired in that state.
                    return Ok(Owner::Stale(Identity::from(&node)));
                }
                other => other?,
            };
            if node.mode() & 0o7777 != 0o600 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "DNS control socket must have mode 0600",
                )
                .into());
            }
            self.check_peer(&stream)?;
            let actual = read_scope(&mut stream).await?;
            Ok(classify_owner(stream, self.scope, actual))
        })
        .await
        .map_err(|_| ControlError::Timeout)?
    }

    /// Called under the network writer lock for a refused socket or by its
    /// owner during acknowledged shutdown. A replacement inode stays intact.
    pub(super) fn unlink(&self, expected: Identity) -> io::Result<()> {
        self.check_directory()?;
        if Identity::from(&self.owned_socket()?) != expected {
            return Err(io::Error::other("DNS control socket changed"));
        }
        fs::remove_file(&self.path)
    }
}

pub(super) fn probe_peer_pidfd() -> io::Result<()> {
    let (stream, _peer) = std::os::unix::net::UnixStream::pair()?;
    peer_pidfd(&stream).map(drop)
}

fn peer_pidfd(stream: &impl AsRawFd) -> io::Result<OwnedFd> {
    let mut raw = -1;
    let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: raw and size point to initialized, writable values with the
    // exact sizes required by getsockopt. Success transfers a new FD to us.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut raw as *mut libc::c_int).cast(),
            &mut size,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: SO_PEERPIDFD returned a new, owned pidfd.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

async fn read_scope(stream: &mut UnixStream) -> io::Result<ListenerScope> {
    let namespace = Identity {
        device: stream.read_u64().await?,
        inode: stream.read_u64().await?,
    };
    let family = stream.read_u8().await?;
    if !matches!(family, 4 | 6) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS listener family",
        ));
    }
    Ok(ListenerScope { namespace, family })
}

fn classify_owner(
    stream: UnixStream,
    expected: Option<ListenerScope>,
    actual: ListenerScope,
) -> Owner {
    if Some(actual) == expected {
        Owner::Connected(stream)
    } else {
        Owner::Previous(PreviousOwner { stream })
    }
}

async fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T, ControlError> {
    let len = stream.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS control frame exceeds one MiB",
        )
        .into());
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    if stream.read(&mut [0; 1]).await? != 0 {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "bytes after DNS control frame").into(),
        );
    }
    Ok(serde_json::from_slice(&body)?)
}

struct BoundedBody(Vec<u8>);
impl io::Write for BoundedBody {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_FRAME - self.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS control frame exceeds one MiB",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn validate_frame_size(message: &DnsControlRequest) -> Result<(), ControlError> {
    serde_json::to_writer(BoundedBody(Vec::new()), message)?;
    Ok(())
}

async fn write_frame<T: Serialize>(
    stream: &mut UnixStream,
    message: &T,
) -> Result<(), ControlError> {
    let mut body = BoundedBody(Vec::new());
    serde_json::to_writer(&mut body, message)?;
    stream.write_u32(body.0.len() as u32).await?;
    stream.write_all(&body.0).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn exchange(
    mut stream: UnixStream,
    request: &DnsControlRequest,
    deadline: Duration,
) -> Result<(), ControlError> {
    timeout(deadline, async {
        write_frame(&mut stream, request).await?;
        let response: DnsControlResponse = read_frame(&mut stream)
            .await
            .map_err(|error| ControlError::Unconfirmed(Box::new(error)))?;
        response
            .validate_for(request)
            .map_err(|error| ControlError::Unconfirmed(Box::new(error.into())))?;
        match response.result {
            DnsControlResult::Rejected { message } => Err(ControlError::Rejected(message)),
            _ => Ok(()),
        }
    })
    .await
    .map_err(|_| ControlError::Timeout)?
}

pub(super) async fn send(
    stream: UnixStream,
    request: &DnsControlRequest,
) -> Result<(), ControlError> {
    exchange(stream, request, DEADLINE).await
}

/// Call after the namespace greeting. Invalid messages never produce an operation.
async fn receive(
    stream: &mut UnixStream,
    network: &str,
) -> Result<(DnsControlRequest, ValidatedDnsControlOperation), ControlError> {
    let request: DnsControlRequest = timeout(DEADLINE, read_frame(stream))
        .await
        .map_err(|_| ControlError::Timeout)??;
    match request.validate_for(network) {
        Ok(operation) => Ok((request, operation)),
        Err(error) => {
            respond(
                stream,
                &request,
                DnsControlResult::Rejected {
                    message: error.to_string(),
                },
            )
            .await?;
            Err(error.into())
        }
    }
}

/// The caller sends success after the registry swap or server shutdown.
pub(super) async fn respond(
    stream: &mut UnixStream,
    request: &DnsControlRequest,
    result: DnsControlResult,
) -> Result<(), ControlError> {
    let reply = DnsControlResponse {
        version: DNS_CONTROL_VERSION,
        request_id: request.request_id,
        network: request.network.clone(),
        result,
    };
    timeout(DEADLINE, write_frame(stream, &reply))
        .await
        .map_err(|_| ControlError::Timeout)?
}

#[cfg(test)]
mod tests;
