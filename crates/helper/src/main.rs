#[cfg(target_os = "linux")]
mod linux {
    use clap::Parser;
    use ipnet::IpNet;
    use serde::Deserialize;
    use std::{
        fs,
        io::{self, Read, Write},
        os::fd::AsRawFd,
        os::unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };
    use vnet_api::PublicationLock;
    use vnet_controller::{DesiredState, Store};
    use vnet_helper_protocol::{
        Operation, ProtocolError, Receipt, ReconcileStatus, Request, Response, VERSION,
        decode_request, encode_response,
    };
    use vnet_identity::IdentityStore;

    const IO_TIMEOUT: Duration = Duration::from_secs(5);

    #[derive(Debug, Parser)]
    #[command(about = "Root-owned local vNET reconciliation helper")]
    struct Args {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, env = "VNET_HELPER_IDENTITY_DATABASE")]
        identity_database: Option<PathBuf>,
        #[arg(long, env = "VNET_HELPER_OVERLAY_CONFIG")]
        overlay_config: Option<PathBuf>,
        #[arg(long)]
        socket_gid: u32,
        #[arg(long = "allow-uid", required = true)]
        allowed_uids: Vec<u32>,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OverlayProfile {
        network: String,
        identity: String,
        private_key_file: PathBuf,
        #[serde(default)]
        addresses: Vec<IpNet>,
        listen_port: u16,
        #[serde(default = "default_mtu")]
        mtu: u32,
        #[serde(default = "default_interface")]
        interface: String,
    }

    fn default_mtu() -> u32 {
        1420
    }
    fn default_interface() -> String {
        "vnet-wg0".into()
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OverlayFile {
        #[serde(default)]
        overlays: Vec<OverlayProfile>,
    }

    struct Service {
        store: Store,
        publication: PublicationLock,
        identity_store: Option<IdentityStore>,
        overlays: Vec<OverlayProfile>,
    }

    fn root_only() -> io::Result<()> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vnet-helper must run with effective UID 0",
            ));
        }
        Ok(())
    }

    fn canonical_database(
        path: &Path,
        operator_gid: u32,
        allowed_uids: &[u32],
    ) -> io::Result<PathBuf> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "database must be an existing regular non-symlink file",
            ));
        }
        let canonical = path.canonicalize()?;
        let final_meta = fs::symlink_metadata(&canonical)?;
        if !final_meta.file_type().is_file() || final_meta.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "database must be a single-link regular file",
            ));
        }
        if !allowed_uids.contains(&final_meta.uid()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "database owner must be an allowlisted operator UID",
            ));
        }
        if !valid_database_permissions(final_meta.mode()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "database file must be mode 0600 for its operator owner",
            ));
        }
        validate_database_parent(&canonical, operator_gid)?;
        Ok(canonical)
    }

    fn valid_database_permissions(mode: u32) -> bool {
        mode & 0o7777 == 0o600
    }

    fn validate_database_parent(database: &Path, operator_gid: u32) -> io::Result<()> {
        let parent = database.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "database has no parent directory",
            )
        })?;
        for directory in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
            let metadata = fs::symlink_metadata(directory)?;
            let is_database_parent = directory == parent;
            let trusted = if is_database_parent {
                metadata.uid() == 0
                    && metadata.gid() == operator_gid
                    && metadata.mode() & 0o7777 == 0o2770
            } else {
                metadata.uid() == 0
                    && (metadata.mode() & 0o022 == 0 || metadata.mode() & 0o1000 != 0)
            };
            if !metadata.is_dir() || !trusted {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "database parent path is not root-controlled operator storage",
                ));
            }
        }
        Ok(())
    }

    fn prepare_socket(path: &Path, gid: u32) -> io::Result<UnixListener> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket path must be absolute",
            ));
        }
        let parent = path.parent().unwrap().canonicalize()?;
        let meta = fs::symlink_metadata(&parent)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket directory must be root-owned and not group/world writable",
            ));
        }
        let socket_path = parent.join(path.file_name().unwrap());
        match fs::symlink_metadata(&socket_path) {
            Ok(existing) if existing.file_type().is_socket() && existing.uid() == 0 => {
                match UnixStream::connect(&socket_path) {
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            "another vnet-helper is already listening on this socket",
                        ));
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                        ) =>
                    {
                        let current = fs::symlink_metadata(&socket_path)?;
                        if !current.file_type().is_socket()
                            || current.uid() != 0
                            || current.dev() != existing.dev()
                            || current.ino() != existing.ino()
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                "socket path changed during stale-socket check",
                            ));
                        }
                        fs::remove_file(&socket_path)?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to replace non-root Unix socket path",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&socket_path)?;
        let bytes = std::ffi::CString::new(socket_path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socket path"))?;
        if unsafe { libc::chown(bytes.as_ptr(), 0, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))?;
        listener.set_nonblocking(false)?;
        Ok(listener)
    }

    fn peer_credentials(stream: &UnixStream) -> io::Result<libc::ucred> {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid peer credentials",
            ));
        }
        Ok(cred)
    }

    fn peer_pidfd(stream: &UnixStream) -> io::Result<std::os::fd::OwnedFd> {
        let mut raw = -1;
        let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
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
        if size as usize != std::mem::size_of::<libc::c_int>() || raw < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid peer pidfd",
            ));
        }
        // SAFETY: SO_PEERPIDFD returns a new, owned pidfd associated with this socket peer.
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) })
    }

    use std::os::fd::FromRawFd;

    fn require_live_peer(fd: &std::os::fd::OwnedFd) -> io::Result<()> {
        let mut pollfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pollfd, 1, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if pollfd.revents != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer process has exited",
            ));
        }
        Ok(())
    }

    fn require_host_netns(pid: libc::pid_t) -> io::Result<()> {
        let peer = fs::metadata(format!("/proc/{pid}/ns/net"))?;
        let host = fs::metadata("/proc/self/ns/net")?;
        if peer.dev() != host.dev() || peer.ino() != host.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer is outside the host network namespace",
            ));
        }
        Ok(())
    }

    fn allowed_uid(uid: u32, allowed: &[u32]) -> bool {
        allowed.contains(&uid)
    }

    fn authenticate(
        stream: &UnixStream,
        allowed: &[u32],
    ) -> io::Result<(libc::ucred, std::os::fd::OwnedFd)> {
        let cred = peer_credentials(stream)?;
        if !allowed_uid(cred.uid, allowed) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer UID is not allowed",
            ));
        }
        if cred.pid <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid peer PID",
            ));
        }
        let pidfd = peer_pidfd(stream)?;
        require_live_peer(&pidfd)?;
        require_host_netns(cred.pid)?;
        Ok((cred, pidfd))
    }

    fn map_writer_error(error: vnet_dataplane::DataplaneError) -> ProtocolError {
        match error {
            vnet_dataplane::DataplaneError::RemoteOwned(_) => ProtocolError::RemoteOwned,
            _ => ProtocolError::ReconcileFailed,
        }
    }

    fn current_desired_state(store: &Store, network: &str) -> Result<DesiredState, ProtocolError> {
        let state = store
            .desired_state(network)
            .map_err(|_| ProtocolError::InvalidDesiredState)?
            .ok_or(ProtocolError::NetworkAbsent)?;
        if state.name() != network {
            return Err(ProtocolError::InvalidDesiredState);
        }
        Ok(state)
    }

    fn validate_desired_state(network: &str, state: &DesiredState) -> Result<(), ProtocolError> {
        if state.name() != network {
            return Err(ProtocolError::InvalidDesiredState);
        }
        match state {
            DesiredState::Present(present) => {
                if present.config.network.name != network
                    || vnet_core::validate_config(&present.config).is_err()
                    || present
                        .endpoints
                        .iter()
                        .any(|endpoint| endpoint.network != network)
                    || present
                        .removed_endpoints
                        .iter()
                        .any(|endpoint| endpoint.network != network)
                {
                    return Err(ProtocolError::InvalidDesiredState);
                }
            }
            DesiredState::Removed(removed) => {
                if removed
                    .endpoints
                    .iter()
                    .any(|endpoint| endpoint.network != network)
                {
                    return Err(ProtocolError::InvalidDesiredState);
                }
            }
        }
        Ok(())
    }

    fn response(request_id: String, result: Result<Receipt, ProtocolError>) -> Response {
        Response {
            version: VERSION,
            request_id,
            result,
        }
    }

    impl Service {
        fn reconcile(&self, network: &str) -> Result<Receipt, ProtocolError> {
            let writer = match vnet_dataplane::NetworkWriter::acquire(network) {
                Ok(writer) => writer,
                Err(error) => {
                    eprintln!(
                        "vnet-helper: NetworkWriter::acquire for `{network}` failed: {error}"
                    );
                    return Err(map_writer_error(error));
                }
            };
            let _publication = self
                .publication
                .acquire()
                .map_err(|_| ProtocolError::Internal)?;
            let state = current_desired_state(&self.store, network)?;
            validate_desired_state(network, &state)?;
            let revision = state.revision();
            let (status, operation) = match &state {
                DesiredState::Present(present) => (
                    ReconcileStatus::Applied,
                    writer.reconcile_with_removals(
                        &present.config,
                        &present.endpoints,
                        &present.removed_endpoints,
                    ),
                ),
                DesiredState::Removed(removed) => (
                    ReconcileStatus::Removed,
                    writer.remove_network(&removed.endpoints),
                ),
            };
            if let Err(error) = operation {
                eprintln!("vnet-helper: local reconciliation of `{network}` failed: {error}");
                return Err(ProtocolError::ReconcileFailed);
            }
            let status_label = match status {
                ReconcileStatus::Applied => "applied",
                ReconcileStatus::Removed => "removed",
            };
            self.store
                .record_reconciliation(
                    network,
                    revision,
                    revision,
                    Some(revision),
                    status_label,
                    None,
                )
                .map_err(|_| ProtocolError::Internal)?;
            match state {
                DesiredState::Present(s) => self.store.acknowledge_present(&s.name, s.revision),
                DesiredState::Removed(s) => self.store.acknowledge_removed(&s.name, s.revision),
            }
            .map_err(|_| ProtocolError::Internal)?;
            Ok(Receipt { revision, status })
        }

        fn reconcile_overlay(&self, network: &str) -> Result<Receipt, ProtocolError> {
            use vnet_overlay::{
                InterfaceName, LinuxBackend, NamespaceName, OverlayContext, SocketNamespace,
            };
            let profile = self
                .overlays
                .iter()
                .find(|p| p.network == network)
                .ok_or(ProtocolError::OverlayNotConfigured)?;
            let identity_store = self
                .identity_store
                .as_ref()
                .ok_or(ProtocolError::OverlayNotConfigured)?;
            let writer =
                vnet_dataplane::NetworkWriter::acquire(network).map_err(map_writer_error)?;
            let _publication = self
                .publication
                .acquire()
                .map_err(|_| ProtocolError::Internal)?;
            let state = current_desired_state(&self.store, network)?;
            validate_desired_state(network, &state)?;
            if !matches!(state, DesiredState::Present(_)) {
                return Err(ProtocolError::NetworkAbsent);
            }
            let namespace = NamespaceName::new(vnet_dataplane::router_namespace_name(network))
                .map_err(|_| ProtocolError::InvalidDesiredState)?;
            let context = OverlayContext::new(
                InterfaceName::new(profile.interface.clone())
                    .map_err(|_| ProtocolError::InvalidDesiredState)?,
                Some(namespace),
                254,
            )
            .with_socket_namespace(SocketNamespace::Root)
            .with_owner(
                vnet_overlay::NodeIdentity::new(&profile.identity)
                    .map_err(|_| ProtocolError::InvalidDesiredState)?,
            );
            let key = read_private_key(&profile.private_key_file)
                .map_err(|_| ProtocolError::InvalidDesiredState)?;
            let public_key = key.public_key();
            let desired = identity_store.overlay_config(
                network,
                &profile.identity,
                key,
                context.clone(),
                profile.addresses.iter().copied().collect(),
                Some(profile.listen_port),
            );
            if matches!(
                desired,
                Err(vnet_identity::OverlayBridgeError::LocalIdentityNotActive(_)
                    | vnet_identity::OverlayBridgeError::LocalKeyMismatch)
            ) && identity_store
                .inactive_membership_key(network, &profile.identity, &public_key)
                .map_err(|_| ProtocolError::Internal)?
            {
                LinuxBackend::new()
                    .retire_member(&context)
                    .map_err(|_| ProtocolError::ReconcileFailed)?;
                return Ok(Receipt {
                    revision: state.revision(),
                    status: ReconcileStatus::Applied,
                });
            }
            let desired = desired
                .map_err(|_| ProtocolError::InvalidDesiredState)?
                .with_mtu(profile.mtu)
                .map_err(|_| ProtocolError::InvalidDesiredState)?;
            vnet_overlay::reconcile(&mut LinuxBackend::new(), &desired)
                .map_err(|_| ProtocolError::ReconcileFailed)?;
            drop(writer);
            Ok(Receipt {
                revision: state.revision(),
                status: ReconcileStatus::Applied,
            })
        }

        fn handle(&self, stream: &mut UnixStream, allowed: &[u32]) -> io::Result<()> {
            stream.set_nonblocking(true)?;
            // Read the bounded frame before replying so a client cannot receive an
            // early denial while it is still writing. Authentication still gates
            // parsing and every stateful operation below.
            let body = match read_request_frame(stream) {
                Ok(body) => body,
                Err(_) => {
                    return send(
                        stream,
                        response(String::new(), Err(ProtocolError::InvalidRequest)),
                    );
                }
            };
            let (cred, pidfd) = match authenticate(stream, allowed) {
                Ok(peer) => peer,
                Err(_) => {
                    return send(
                        stream,
                        response(String::new(), Err(ProtocolError::Unauthorized)),
                    );
                }
            };
            // Recheck the peer after the complete frame is read and before any mutation.
            if require_live_peer(&pidfd).is_err() || require_host_netns(cred.pid).is_err() {
                return send(
                    stream,
                    response(String::new(), Err(ProtocolError::Unauthorized)),
                );
            }
            let request: Request = match decode_request(&body) {
                Ok(request) => request,
                Err(_) => {
                    return send(
                        stream,
                        response(String::new(), Err(ProtocolError::InvalidRequest)),
                    );
                }
            };
            let result = if request.version != VERSION {
                Err(ProtocolError::UnsupportedVersion)
            } else if request.request_id.is_empty()
                || request.request_id.len() > 128
                || request.request_id.chars().any(char::is_control)
            {
                Err(ProtocolError::InvalidRequest)
            } else {
                match request.operation {
                    Operation::ReconcileNetwork { network } if valid_network(&network) => {
                        self.reconcile(&network)
                    }
                    Operation::ReconcileOverlay { network } if valid_network(&network) => {
                        self.reconcile_overlay(&network)
                    }
                    _ => Err(ProtocolError::InvalidRequest),
                }
            };
            send(stream, response(request.request_id, result))
        }
    }

    fn valid_network(network: &str) -> bool {
        vnet_core::validate_name(network).is_ok()
    }

    fn read_private_key(path: &Path) -> io::Result<vnet_overlay::PrivateKey> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o7777 != 0o600 || meta.len() > 46 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WireGuard private key must be a root-owned mode 0600 regular file of at most 46 bytes",
            ));
        }
        let mut raw = String::new();
        file.take(47).read_to_string(&mut raw)?;
        if raw.ends_with('\n') {
            raw.pop();
            if raw.ends_with('\r') {
                raw.pop();
            }
        }
        vnet_overlay::PrivateKey::parse(raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    fn load_overlay_config(path: Option<&Path>) -> io::Result<Vec<OverlayProfile>> {
        let Some(path) = path else {
            return Ok(Vec::new());
        };
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file()
            || meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || meta.len() > 64 * 1024
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "overlay config must be a root-owned, non-group/world-writable regular file no larger than 64 KiB",
            ));
        }
        let contents = fs::read_to_string(path)?;
        let config: OverlayFile =
            toml::from_str(&contents).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut seen = std::collections::BTreeSet::new();
        for profile in &config.overlays {
            if !valid_network(&profile.network)
                || vnet_overlay::NodeIdentity::new(&profile.identity).is_err()
                || !profile.private_key_file.is_absolute()
                || profile.listen_port == 0
                || profile.addresses.is_empty()
                || profile.mtu < 1280
                || profile.mtu > 9000
                || vnet_overlay::InterfaceName::new(profile.interface.clone()).is_err()
                || !seen.insert(profile.network.clone())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid or duplicate overlay profile",
                ));
            }
            // Validate the key path and metadata at startup so a broken profile is not silently accepted.
            read_private_key(&profile.private_key_file)?;
        }
        Ok(config.overlays)
    }

    fn prepare_identity_database(
        path: &Path,
        operator_gid: u32,
        allowed_uids: &[u32],
    ) -> io::Result<IdentityStore> {
        let database = canonical_database(path, operator_gid, allowed_uids)?;
        let meta = fs::symlink_metadata(&database)?;
        if !meta.file_type().is_file()
            || !allowed_uids.contains(&meta.uid())
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "identity database must be an allowlisted operator-owned regular mode 0600 file",
            ));
        }
        if meta.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "identity database must have one hard link",
            ));
        }
        // IdentityStore tightens existing WAL/SHM permissions while opening the
        // database. Validate them first so a hard link cannot make that chmod
        // modify an unrelated file before the helper rejects the sidecar.
        validate_identity_sidecars(&database, operator_gid, allowed_uids)?;
        let store = IdentityStore::open(&database).map_err(|e| io::Error::other(e.to_string()))?;
        // IdentityStore secures SQLite's WAL files to 0600. Preserve operator ownership so
        // the CLI can reopen the same database after the root helper initializes WAL mode.
        validate_identity_sidecars(&database, operator_gid, allowed_uids)?;
        for suffix in ["-wal", "-shm"] {
            let mut sidecar_name = database.as_os_str().to_os_string();
            sidecar_name.push(suffix);
            let sidecar = PathBuf::from(sidecar_name);
            match fs::symlink_metadata(&sidecar) {
                Ok(_) => {
                    let cpath = std::ffi::CString::new(sidecar.as_os_str().as_encoded_bytes())
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "invalid identity database path",
                            )
                        })?;
                    if unsafe { libc::chown(cpath.as_ptr(), meta.uid(), meta.gid()) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(store)
    }

    fn validate_identity_sidecars(
        database: &Path,
        operator_gid: u32,
        allowed_uids: &[u32],
    ) -> io::Result<()> {
        for suffix in ["-wal", "-shm"] {
            let mut sidecar_name = database.as_os_str().to_os_string();
            sidecar_name.push(suffix);
            let sidecar = PathBuf::from(sidecar_name);
            match fs::symlink_metadata(&sidecar) {
                Ok(metadata)
                    if metadata.file_type().is_file()
                        && metadata.nlink() == 1
                        && (allowed_uids.contains(&metadata.uid()) || metadata.uid() == 0)
                        && metadata.gid() == operator_gid
                        && metadata.mode() & 0o7777 == 0o600 => {}
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "identity database sidecar must be a single-link, mode 0600 operator or root-owned regular file in the operator group",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn send(stream: &mut UnixStream, response: Response) -> io::Result<()> {
        let body = encode_response(&response)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let deadline = Instant::now() + IO_TIMEOUT;
        write_deadline(stream, &(body.len() as u32).to_be_bytes(), deadline)?;
        write_deadline(stream, &body, deadline)
    }

    fn wait_fd(stream: &UnixStream, events: i16, deadline: Instant) -> io::Result<()> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "helper request deadline expired",
                ));
            }
            let millis = remaining
                .as_millis()
                .saturating_add(1)
                .min(i32::MAX as u128) as i32;
            let mut descriptor = libc::pollfd {
                fd: stream.as_raw_fd(),
                events,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
            if ready > 0 {
                return Ok(());
            }
            if ready == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "helper request deadline expired",
                ));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn read_deadline(stream: &UnixStream, bytes: &mut [u8], deadline: Instant) -> io::Result<()> {
        let mut offset = 0;
        while offset < bytes.len() {
            wait_fd(stream, libc::POLLIN, deadline)?;
            match (&*stream).read(&mut bytes[offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short helper frame",
                    ));
                }
                Ok(count) => offset += count,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn write_deadline(stream: &UnixStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
        let mut offset = 0;
        while offset < bytes.len() {
            wait_fd(stream, libc::POLLOUT, deadline)?;
            match (&*stream).write(&bytes[offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short helper response",
                    ));
                }
                Ok(count) => offset += count,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn read_request_frame(stream: &UnixStream) -> io::Result<Vec<u8>> {
        read_request_frame_until(stream, Instant::now() + IO_TIMEOUT)
    }

    fn read_request_frame_until(stream: &UnixStream, deadline: Instant) -> io::Result<Vec<u8>> {
        let mut header = [0u8; 4];
        read_deadline(stream, &mut header, deadline)?;
        let len = u32::from_be_bytes(header) as usize;
        if len == 0 || len > vnet_helper_protocol::MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid helper frame length",
            ));
        }
        let mut body = vec![0; len];
        read_deadline(stream, &mut body, deadline)?;
        Ok(body)
    }

    pub fn run() -> io::Result<()> {
        root_only()?;
        // Keep SQLite WAL/SHM sidecars writable by the trusted operator group,
        // while preventing access by other local users. The DB parent is setgid.
        unsafe {
            libc::umask(0o007);
        }
        let args = Args::parse();
        let database = canonical_database(&args.database, args.socket_gid, &args.allowed_uids)?;
        let store = Store::open_existing(&database).map_err(|e| io::Error::other(e.to_string()))?;
        let overlays = load_overlay_config(args.overlay_config.as_deref())?;
        let identity_store = match (args.identity_database.as_deref(), overlays.is_empty()) {
            (Some(path), false) => Some(prepare_identity_database(
                path,
                args.socket_gid,
                &args.allowed_uids,
            )?),
            (None, false) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--identity-database is required when overlays are configured",
                ));
            }
            _ => None,
        };
        let publication = PublicationLock::for_database_in_group(&database, args.socket_gid)?;
        // Create and validate the shared sidecar before unprivileged CLI writers
        // can attempt their first mutation. Keep the lock file persistent.
        drop(publication.acquire()?);
        let listener = prepare_socket(&args.socket, args.socket_gid)?;
        let service = Service {
            store,
            publication,
            identity_store,
            overlays,
        };
        for connection in listener.incoming() {
            match connection {
                Ok(mut stream) => {
                    let _ = service.handle(&mut stream, &args.allowed_uids);
                }
                Err(error) => eprintln!("vnet-helper: socket accept failed: {error}"),
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn network_config(name: &str) -> vnet_core::NetworkConfig {
            vnet_core::NetworkConfig {
                network: vnet_core::NetworkSpec {
                    name: name.to_owned(),
                    cidr: "10.90.0.0/16".parse().unwrap(),
                    default_policy: "deny".into(),
                    encryption: "wireguard".into(),
                },
                subnets: vec![],
                policies: vec![],
                peering_policies: vec![],
                dns: None,
                gateway: None,
            }
        }

        #[test]
        fn caller_uid_must_be_allowlisted() {
            assert!(allowed_uid(1000, &[1000, 1001]));
            assert!(!allowed_uid(1002, &[1000, 1001]));
        }

        #[test]
        fn authenticates_an_allowed_unprivileged_local_peer() {
            let (server, _client) = UnixStream::pair().unwrap();
            // CI runs the helper test binary as an ordinary user on Linux.
            let uid = unsafe { libc::geteuid() };
            match authenticate(&server, &[uid]) {
                Ok((credentials, pidfd)) => {
                    assert_eq!(credentials.uid, uid);
                    require_live_peer(&pidfd).unwrap();
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EACCES) | Some(libc::ENOPROTOOPT)
                    ) =>
                {
                    // Some kernels deny SO_PEERPIDFD to this unprivileged test process.
                    eprintln!("skipping SO_PEERPIDFD authorization path: {error}");
                }
                Err(error) => panic!("peer authentication unexpectedly failed: {error}"),
            }
        }

        #[test]
        fn denies_a_uid_outside_the_allowlist() {
            let (server, _client) = UnixStream::pair().unwrap();
            let uid = unsafe { libc::geteuid() };
            assert!(authenticate(&server, &[uid.wrapping_add(1)]).is_err());
        }

        #[test]
        fn pidfd_reports_exited_process() {
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                unsafe { libc::_exit(0) };
            }
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) as i32 };
            assert!(fd >= 0);
            // SAFETY: successful pidfd_open returns a fresh owned descriptor.
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            let mut status = 0;
            unsafe {
                libc::waitpid(child, &mut status, 0);
            }
            assert!(require_live_peer(&fd).is_err());
        }

        #[test]
        fn rejects_network_namespace_mismatch_when_unshare_is_available() {
            let mut fds = [0; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                unsafe {
                    libc::close(fds[0]);
                    let changed = libc::unshare(libc::CLONE_NEWNET) == 0;
                    let marker = if changed { 1u8 } else { 0u8 };
                    libc::write(fds[1], (&marker as *const u8).cast(), 1);
                    if changed {
                        loop {
                            libc::pause();
                        }
                    }
                    libc::_exit(0);
                }
            }
            unsafe {
                libc::close(fds[1]);
            }
            let mut marker = 0u8;
            assert_eq!(
                unsafe { libc::read(fds[0], (&mut marker as *mut u8).cast(), 1) },
                1
            );
            unsafe {
                libc::close(fds[0]);
            }
            let mismatched = marker == 1 && require_host_netns(child).is_err();
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, std::ptr::null_mut(), 0);
            }
            if marker == 1 {
                assert!(mismatched);
            } else {
                eprintln!(
                    "skipping namespace mismatch assertion: unshare(CLONE_NEWNET) is unavailable"
                );
            }
        }

        #[test]
        fn rejects_invalid_network_names() {
            assert!(valid_network("blue-net"));
            assert!(!valid_network("../etc"));
            assert!(!valid_network(""));
        }

        #[test]
        fn missing_desired_state_is_rejected() {
            let store = Store::in_memory().unwrap();
            assert_eq!(
                current_desired_state(&store, "missing").unwrap_err(),
                ProtocolError::NetworkAbsent
            );
        }

        #[test]
        fn rejects_database_under_non_root_controlled_parent() {
            let path = std::env::temp_dir().join("controller.db");
            assert!(validate_database_parent(&path, unsafe { libc::getegid() }).is_err());
        }

        #[test]
        fn database_file_permissions_are_owner_only() {
            assert!(valid_database_permissions(0o100600));
            assert!(!valid_database_permissions(0o100660));
            assert!(!valid_database_permissions(0o100644));
            assert!(!valid_database_permissions(0o100604));
            assert!(!valid_database_permissions(0o104600));
        }

        #[test]
        fn rejects_a_hard_linked_identity_sidecar_before_opening_the_store() {
            let dir = std::env::temp_dir().join(format!(
                "vnet-helper-identity-sidecar-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            let database = dir.join("identity.db");
            let target = dir.join("unrelated");
            fs::write(&target, b"leave this file alone").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
            let mut sidecar_name = database.as_os_str().to_os_string();
            sidecar_name.push("-wal");
            let sidecar = PathBuf::from(sidecar_name);
            fs::hard_link(&target, &sidecar).unwrap();

            assert!(
                validate_identity_sidecars(
                    &database,
                    unsafe { libc::getegid() },
                    &[unsafe { libc::geteuid() }]
                )
                .is_err()
            );
            assert_eq!(
                fs::metadata(&target).unwrap().mode() & 0o777,
                0o644,
                "preflight must not change the linked target's permissions"
            );
            fs::remove_dir_all(dir).unwrap();
        }

        #[test]
        fn accepts_provisioned_root_operator_database_parent_when_root_is_available() {
            const OPERATOR_UID: u32 = 65_534;
            const OPERATOR_GID: u32 = 65_534;
            if unsafe { libc::geteuid() } != 0 {
                eprintln!("skipping root-owned DB-parent fixture: test process is not root");
                return;
            }
            let dir =
                PathBuf::from("/tmp").join(format!("vnet-helper-db-parent-{}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let dir_c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::chown(dir_c.as_ptr(), 0, OPERATOR_GID) }, 0);
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o2770)).unwrap();
            let database = dir.join("controller.db");
            fs::write(&database, b"").unwrap();
            let database_c =
                std::ffi::CString::new(database.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(
                unsafe { libc::chown(database_c.as_ptr(), OPERATOR_UID, OPERATOR_GID) },
                0
            );
            fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                canonical_database(&database, OPERATOR_GID, &[OPERATOR_UID]).unwrap(),
                database.canonicalize().unwrap()
            );
            fs::remove_dir_all(dir).unwrap();
        }

        #[test]
        fn reads_and_validates_the_exact_current_present_revision() {
            let store = Store::in_memory().unwrap();
            store.apply(&network_config("blue")).unwrap();
            let state = current_desired_state(&store, "blue").unwrap();
            assert_eq!(state.revision(), 1);
            validate_desired_state("blue", &state).unwrap();
        }

        #[test]
        fn invalid_present_config_is_rejected_before_reconciliation() {
            let mut config = network_config("blue");
            config.network.default_policy = "allow".into();
            let state = DesiredState::Present(Box::new(vnet_controller::PresentState {
                name: "blue".into(),
                revision: 7,
                config,
                endpoints: vec![],
                removed_endpoints: vec![],
            }));
            assert_eq!(
                validate_desired_state("blue", &state),
                Err(ProtocolError::InvalidDesiredState)
            );
        }

        #[test]
        fn removed_state_keeps_its_exact_removal_revision() {
            let store = Store::in_memory().unwrap();
            store.apply(&network_config("blue")).unwrap();
            store.remove_network("blue").unwrap();
            let state = current_desired_state(&store, "blue").unwrap();
            assert_eq!(state.revision(), 2);
            assert!(matches!(state, DesiredState::Removed(_)));
            validate_desired_state("blue", &state).unwrap();
        }

        #[test]
        fn remote_owned_writer_error_maps_to_typed_protocol_error() {
            assert_eq!(
                map_writer_error(vnet_dataplane::DataplaneError::RemoteOwned("blue".into())),
                ProtocolError::RemoteOwned
            );
        }

        #[test]
        fn partial_frame_expires_at_one_absolute_deadline() {
            let (server, _client) = UnixStream::pair().unwrap();
            server.set_nonblocking(true).unwrap();
            let error =
                read_request_frame_until(&server, Instant::now() + Duration::from_millis(10))
                    .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }

        #[test]
        fn slow_drip_cannot_extend_the_total_frame_deadline() {
            let (server, mut client) = UnixStream::pair().unwrap();
            server.set_nonblocking(true).unwrap();
            let sender = std::thread::spawn(move || {
                client.write_all(&4u32.to_be_bytes()).unwrap();
                for byte in b"slow" {
                    std::thread::sleep(Duration::from_millis(10));
                    client.write_all(&[*byte]).unwrap();
                }
            });
            let error =
                read_request_frame_until(&server, Instant::now() + Duration::from_millis(25))
                    .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            sender.join().unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = linux::run() {
        eprintln!("vnet-helper: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("vnet-helper is available on Linux only");
    std::process::exit(1);
}
