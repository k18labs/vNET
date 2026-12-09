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

pub(super) enum Owner {
    Missing,
    Stale(Identity),
    Connected(UnixStream),
    Previous(PreviousOwner),
}

/// An authenticated live owner left in a prior namespace can only be stopped.
pub(super) struct PreviousOwner {
    pub(super) namespace: Identity,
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
    scope: Identity,
    host: Identity,
}

impl ControlEndpoint {
    /// Construct under the router writer lock, after creating the router namespace.
    pub(super) fn for_network(network: &str) -> io::Result<Self> {
        let name = crate::linux::router_namespace_name(network);
        let scope = Identity::from(&fs::metadata(Path::new("/run/netns").join(&name))?);
        Self::new(
            Path::new(RUNTIME),
            &name,
            0,
            scope,
            Identity::from(&fs::metadata("/proc/1/ns/net")?),
        )
    }

    #[cfg(test)]
    fn in_directory(directory: &Path, name: &str, uid: u32) -> io::Result<Self> {
        Self::new(
            directory,
            name,
            uid,
            Identity::from(&fs::metadata("/proc/thread-self/ns/net")?),
            Identity::from(&fs::metadata("/proc/self/ns/net")?),
        )
    }

    fn new(
        directory: &Path,
        hashed_name: &str,
        uid: u32,
        scope: Identity,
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

    fn socket_id(&self) -> io::Result<Identity> {
        let st = fs::symlink_metadata(&self.path)?;
        if !st.file_type().is_socket() || st.uid() != self.uid || st.mode() & 0o7777 != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted DNS control socket",
            ));
        }
        Ok(Identity::from(&st))
    }

    /// Bind on the dedicated DNS thread after setns, while startup is serialized.
    pub(super) fn bind(&self) -> Result<(UnixListener, Identity), ControlError> {
        self.check_directory()?;
        if self.scope != Identity::from(&fs::metadata("/proc/thread-self/ns/net")?) {
            return Err(ControlError::NamespaceMismatch);
        }
        let listener = UnixListener::bind(&self.path)?;
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
        Ok((listener, self.socket_id()?))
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
        let peer = peer_pidfd(stream)?;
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
        timeout(DEADLINE, async {
            stream.write_u64(self.scope.device).await?;
            stream.write_u64(self.scope.inode).await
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
        let identity = match self.socket_id() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Owner::Missing),
            other => other?,
        };
        timeout(DEADLINE, async {
            let mut stream = match UnixStream::connect(&self.path).await {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    return Ok(Owner::Stale(identity));
                }
                other => other?,
            };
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
        if self.socket_id()? != expected {
            return Err(io::Error::other("DNS control socket changed"));
        }
        fs::remove_file(&self.path)
    }
}

fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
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

async fn read_scope(stream: &mut UnixStream) -> io::Result<Identity> {
    Ok(Identity {
        device: stream.read_u64().await?,
        inode: stream.read_u64().await?,
    })
}

fn classify_owner(stream: UnixStream, expected: Identity, actual: Identity) -> Owner {
    if actual == expected {
        Owner::Connected(stream)
    } else {
        Owner::Previous(PreviousOwner {
            namespace: actual,
            stream,
        })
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
