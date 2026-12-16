#[cfg(target_os = "linux")]
mod cgroup;
#[cfg(target_os = "linux")]
mod deadline;
#[cfg(target_os = "linux")]
mod peer;
#[cfg(target_os = "linux")]
mod run;
#[cfg(target_os = "linux")]
mod trampoline;

#[cfg(target_os = "linux")]
mod linux {
    #[path = "docker.rs"]
    mod docker;
    mod libvirt_vm;

    use crate::{
        deadline::{read_deadline, write_deadline},
        peer::PeerIdentity,
    };
    use clap::Parser;
    use ipnet::IpNet;
    use serde::Deserialize;
    use std::{
        collections::{HashMap, HashSet},
        fs, io,
        os::unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::{Path, PathBuf},
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    use vnet_api::PublicationLock;
    use vnet_controller::{
        DesiredState, LocalAuditEvent, LocalAuditOperation, LocalAuditOutcome, RunSession, Store,
    };
    use vnet_core::Endpoint;
    use vnet_dataplane::NetworkWriter;
    use vnet_decision_audit::{
        AsyncDecisionCollector, CollectorConfig, CollectorStatus, DecisionStore, Retention,
    };
    use vnet_helper_protocol::{
        Operation, ProtocolError, Receipt, ReconcileStatus, Request, Response, RunWorkload,
        VERSION, WorkloadError, WorkloadFrame, decode_request, encode_response,
    };
    use vnet_identity::IdentityStore;

    const IO_TIMEOUT: Duration = Duration::from_secs(5);
    const CONNECTION_WORKERS: usize = 16;
    const OVERLAY_WATCH_INTERVAL: Duration = Duration::from_secs(30);
    const OVERLAY_RETRY_INITIAL: Duration = Duration::from_secs(1);
    const OVERLAY_RETRY_MAX: Duration = Duration::from_secs(60);

    #[derive(Debug, Parser)]
    #[command(about = "Root-owned local vNET reconciliation helper")]
    struct Args {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, env = "VNET_HELPER_DOCKER_SOCKET")]
        docker_socket: Option<PathBuf>,
        #[arg(long, env = "VNET_HELPER_IDENTITY_DATABASE")]
        identity_database: Option<PathBuf>,
        #[arg(long, env = "VNET_HELPER_OVERLAY_CONFIG")]
        overlay_config: Option<PathBuf>,
        /// Root-owned, mode-0600 local policy decision database. Capture is disabled without it.
        #[arg(long, env = "VNET_HELPER_DECISION_AUDIT_DB")]
        decision_audit_db: Option<PathBuf>,
        /// NFLOG group used by helper-managed local router decision capture.
        #[arg(long, env = "VNET_HELPER_DECISION_AUDIT_GROUP", default_value_t = 16)]
        decision_audit_group: u16,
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
        /// Reconcile this overlay automatically while vnet-helper is running.
        #[serde(default)]
        automatic_reconcile: bool,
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
        decision_audit: Option<HelperDecisionAudit>,
        decision_collectors: std::sync::Mutex<HashMap<String, HelperDecisionCollector>>,
        decision_audit_shutting_down: AtomicBool,
        retired_overlay_memberships: std::sync::Mutex<HashSet<(String, String)>>,
        workload_slots: [std::sync::Mutex<()>; CONNECTION_WORKERS - 1],
        #[cfg(test)]
        skip_dataplane_reconcile: bool,
    }

    #[derive(Clone)]
    struct HelperDecisionAudit {
        store: DecisionStore,
        group: u16,
    }

    struct HelperDecisionCollector {
        identity: (u64, u64),
        revision: u64,
        fingerprint: String,
        collector: Option<AsyncDecisionCollector>,
        pending: bool,
        removed: bool,
        observers_installed: bool,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum MissingMembershipCleanup {
        RetireOwnedMember,
        AlreadyRetired,
        RejectUnownedProfile,
    }

    fn missing_membership_cleanup(
        watcher: bool,
        receipt_owned_member: bool,
        already_retired: bool,
    ) -> MissingMembershipCleanup {
        if !watcher {
            MissingMembershipCleanup::RejectUnownedProfile
        } else if receipt_owned_member {
            MissingMembershipCleanup::RetireOwnedMember
        } else if already_retired {
            MissingMembershipCleanup::AlreadyRetired
        } else {
            MissingMembershipCleanup::RejectUnownedProfile
        }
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

    struct OperatorDatabaseDirectory {
        directory: fs::File,
        restored: bool,
    }

    impl OperatorDatabaseDirectory {
        fn freeze(path: &Path, operator_gid: u32) -> io::Result<Self> {
            use std::os::unix::fs::OpenOptionsExt;

            let parent = path.parent().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "database has no parent directory",
                )
            })?;
            let parent = parent.canonicalize()?;
            let directory = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(parent)?;
            let metadata = directory.metadata()?;
            let mode = metadata.mode() & 0o7777;
            // 02750 is reserved for a prior interrupted startup freeze. The normal
            // provisioned mode is 02770, which this guard restores after startup.
            if !metadata.is_dir()
                || metadata.uid() != 0
                || metadata.gid() != operator_gid
                || !matches!(mode, 0o2750 | 0o2770)
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "database parent must be root-owned operator storage with mode 02750 or 02770",
                ));
            }
            let guard = Self {
                directory,
                restored: false,
            };
            if mode != 0o2750 {
                guard.set_mode(0o2750)?;
            }
            Ok(guard)
        }

        fn set_mode(&self, mode: u32) -> io::Result<()> {
            use std::os::fd::AsRawFd;
            if unsafe { libc::fchmod(self.directory.as_raw_fd(), mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn restore(mut self) -> io::Result<()> {
            self.set_mode(0o2770)?;
            self.restored = true;
            Ok(())
        }
    }

    impl Drop for OperatorDatabaseDirectory {
        fn drop(&mut self) {
            if !self.restored
                && let Err(error) = self.set_mode(0o2770)
            {
                eprintln!(
                    "vnet-helper: could not restore operator database directory mode: {error}"
                );
            }
        }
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
                    && matches!(metadata.mode() & 0o7777, 0o2750 | 0o2770)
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
        fn reconcile_audited(
            &self,
            actor_uid: u32,
            request_id: &str,
            network: &str,
        ) -> Result<Receipt, ProtocolError> {
            self.record_audited_reconcile(
                actor_uid,
                request_id,
                network,
                LocalAuditOperation::NetworkReconcile,
                || self.reconcile(network),
            )
        }

        fn overlay_reconcile_audited(
            &self,
            actor_uid: u32,
            request_id: &str,
            network: &str,
        ) -> Result<Receipt, ProtocolError> {
            self.record_audited_reconcile(
                actor_uid,
                request_id,
                network,
                LocalAuditOperation::OverlayReconcile,
                || self.reconcile_overlay(network),
            )
        }

        fn overlay_watch_once(&self, network: &str, request_id: &str) -> Result<(), ProtocolError> {
            let mut event_id = None;
            let result = self.reconcile_overlay_with_change(
                network,
                &mut || {
                    event_id = Some(self.record_overlay_watch_start(request_id, network)?);
                    Ok(())
                },
                true,
            );
            match result {
                Ok((_, false)) if event_id.is_none() => Ok(()),
                Ok((receipt, true)) => {
                    let id = event_id.ok_or(ProtocolError::Internal)?;
                    self.complete_overlay_watch_audit(
                        id,
                        LocalAuditOutcome::Applied,
                        Some(receipt.revision),
                    )?;
                    Ok(())
                }
                Err(error) => {
                    let id = match event_id {
                        Some(id) => id,
                        None => self.record_overlay_watch_start(request_id, network)?,
                    };
                    self.complete_overlay_watch_audit(id, LocalAuditOutcome::Failed, None)?;
                    Err(error)
                }
                Ok(_) => Err(ProtocolError::Internal),
            }
        }

        fn record_overlay_watch_start(
            &self,
            request_id: &str,
            network: &str,
        ) -> Result<i64, ProtocolError> {
            let occurred_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ProtocolError::Internal)?
                .as_secs();
            let event = LocalAuditEvent {
                occurred_at: i64::try_from(occurred_at).map_err(|_| ProtocolError::Internal)?,
                request_id: request_id.to_owned(),
                actor_uid: 0,
                operation: LocalAuditOperation::OverlayAutomaticReconcile,
                target: network.to_owned(),
            };
            self.store
                .record_helper_audit_start(&event)
                .map_err(|_| ProtocolError::Internal)
        }

        fn complete_overlay_watch_audit(
            &self,
            id: i64,
            outcome: LocalAuditOutcome,
            revision: Option<i64>,
        ) -> Result<(), ProtocolError> {
            let completed_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|duration| i64::try_from(duration.as_secs()).ok())
                .unwrap_or_default();
            self.store
                .complete_local_audit_event(id, completed_at, outcome, revision)
                .map_err(|_| ProtocolError::Internal)
        }

        fn record_audited_reconcile(
            &self,
            actor_uid: u32,
            request_id: &str,
            network: &str,
            operation: LocalAuditOperation,
            action: impl FnOnce() -> Result<Receipt, ProtocolError>,
        ) -> Result<Receipt, ProtocolError> {
            let occurred_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ProtocolError::Internal)?
                .as_secs();
            let event = LocalAuditEvent {
                occurred_at: i64::try_from(occurred_at).map_err(|_| ProtocolError::Internal)?,
                request_id: request_id.to_owned(),
                actor_uid,
                operation,
                target: network.to_owned(),
            };
            let event_id = self
                .store
                .record_helper_audit_start(&event)
                .map_err(|_| ProtocolError::Internal)?;
            let result = action();
            let completed_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|duration| i64::try_from(duration.as_secs()).ok())
                .unwrap_or_default();
            let (outcome, revision) = match &result {
                Ok(receipt) => (LocalAuditOutcome::Applied, Some(receipt.revision)),
                Err(_) => (LocalAuditOutcome::Failed, None),
            };
            if self
                .store
                .complete_local_audit_event(event_id, completed_at, outcome, revision)
                .is_err()
            {
                eprintln!("vnet-helper could not complete reconciliation audit event {event_id}");
                if result.is_ok() {
                    return Err(ProtocolError::Internal);
                }
            }
            result
        }

        fn reconcile(&self, network: &str) -> Result<Receipt, ProtocolError> {
            #[cfg(test)]
            if self.skip_dataplane_reconcile {
                let state = current_desired_state(&self.store, network)?;
                validate_desired_state(network, &state)?;
                return Ok(Receipt {
                    revision: state.revision(),
                    vm_endpoint: None,
                    status: match state {
                        DesiredState::Present(_) => ReconcileStatus::Applied,
                        DesiredState::Removed(_) => ReconcileStatus::Removed,
                    },
                });
            }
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
            self.reconcile_locked(network, &writer)
        }

        fn reconcile_locked(
            &self,
            network: &str,
            writer: &NetworkWriter<'_>,
        ) -> Result<Receipt, ProtocolError> {
            self.reconcile_locked_with_domains(network, writer, &libvirt_vm::inspect_system_domain)
        }

        fn reconcile_locked_with_domains(
            &self,
            network: &str,
            writer: &NetworkWriter<'_>,
            inspect: libvirt_vm::Inspect<'_>,
        ) -> Result<Receipt, ProtocolError> {
            let state = current_desired_state(&self.store, network)?;
            validate_desired_state(network, &state)?;
            let (live, removed) = match &state {
                DesiredState::Present(present) => (
                    present.endpoints.as_slice(),
                    present.removed_endpoints.as_slice(),
                ),
                DesiredState::Removed(removed) => (&[][..], removed.endpoints.as_slice()),
            };
            if live
                .iter()
                .chain(removed)
                .any(|e| e.attachment == vnet_core::EndpointAttachment::VmTap)
            {
                self.require_local_authority()?;
            }
            libvirt_vm::guard_removals(writer, removed, inspect)?;
            let revision = state.revision();
            let (status, operation) = match &state {
                DesiredState::Present(present) => (
                    ReconcileStatus::Applied,
                    self.reconcile_present_locked(present, writer),
                ),
                DesiredState::Removed(removed) => {
                    self.retire_overlay_locked(network)?;
                    let result = writer
                        .remove_network(&removed.endpoints)
                        .map_err(|_| ProtocolError::ReconcileFailed);
                    if result.is_ok() {
                        self.stop_decision_collector(network);
                    }
                    (ReconcileStatus::Removed, result)
                }
            };
            if let Err(error) = operation {
                eprintln!("vnet-helper: local reconciliation of `{network}` failed: {error:?}");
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
            Ok(Receipt {
                revision,
                status,
                vm_endpoint: None,
            })
        }

        fn reconcile_present_locked(
            &self,
            present: &vnet_controller::PresentState,
            writer: &NetworkWriter<'_>,
        ) -> Result<(), ProtocolError> {
            let reconcile = || {
                writer
                    .reconcile_with_removals(
                        &present.config,
                        &present.endpoints,
                        &present.removed_endpoints,
                    )
                    .map_err(|_| ProtocolError::ReconcileFailed)
            };
            let Some(audit) = &self.decision_audit else {
                return reconcile();
            };
            if self.decision_audit_shutting_down.load(Ordering::Acquire) {
                return reconcile();
            }
            let generation = u64::try_from(present.revision)
                .ok()
                .filter(|r| *r > 0)
                .ok_or(ProtocolError::InvalidDesiredState)?;
            let inspect = || {
                let identity = writer
                    .existing_decision_capture_namespace_identity()
                    .map_err(|_| ProtocolError::ReconcileFailed)?
                    .ok_or(ProtocolError::ReconcileFailed)?;
                let fingerprint = writer
                    .enforcement_fingerprint(&present.config)
                    .map_err(|_| ProtocolError::ReconcileFailed)?;
                Ok::<_, ProtocolError>((identity, fingerprint))
            };

            let cached = self
                .decision_collectors
                .lock()
                .expect("helper decision collector map poisoned")
                .get(&present.name)
                .filter(|active| !active.removed && active.revision == generation)
                .map(|active| (active.identity, active.fingerprint.clone()));
            // Check the ordinary enforcement and endpoint health independently of NFLOG.
            // A missing observer or listener alone never requires a policy rewrite.
            let (verified, replaced) = if let Some(expected) = cached
                && present.removed_endpoints.is_empty()
                && self
                    .store
                    .reconciliation_status(&present.name)
                    .map_err(|_| ProtocolError::Internal)?
                    .is_some_and(|s| {
                        s.applied_revision == Some(present.revision) && s.status == "applied"
                    })
                && inspect().as_ref() == Ok(&expected)
                && writer.endpoints_ready(&present.endpoints).unwrap_or(false)
                && writer
                    .endpoint_addresses_ready(&present.config, &present.endpoints)
                    .unwrap_or(false)
                && writer
                    .endpoint_routes_ready(&present.endpoints)
                    .unwrap_or(false)
                && writer
                    .endpoint_network_routes_ready(&present.config, &present.endpoints)
                    .unwrap_or(false)
                && writer
                    .dns_state_ready(&present.config, &present.endpoints)
                    .unwrap_or(false)
                && writer
                    .gateway_ready(&present.config, &present.endpoints)
                    .unwrap_or(false)
            {
                (expected, false)
            } else {
                reconcile()?;
                (inspect()?, true)
            };
            if let Err(error) =
                self.update_capture(writer, present, audit, generation, &verified, replaced)
            {
                eprintln!(
                    "vnet-helper: decision capture unavailable for {} revision {generation}: {error}",
                    present.name
                );
                if inspect()? != verified {
                    return Err(ProtocolError::ReconcileFailed);
                }
            }
            Ok(())
        }

        fn update_capture(
            &self,
            writer: &NetworkWriter<'_>,
            present: &vnet_controller::PresentState,
            audit: &HelperDecisionAudit,
            generation: u64,
            verified: &((u64, u64), String),
            replaced: bool,
        ) -> Result<(), String> {
            let (identity, fingerprint) = verified;
            let mut collectors = self
                .decision_collectors
                .lock()
                .expect("helper decision collector map poisoned");
            if self.decision_audit_shutting_down.load(Ordering::Acquire) {
                return Ok(());
            }
            let active =
                collectors
                    .entry(present.name.clone())
                    .or_insert_with(|| HelperDecisionCollector {
                        identity: *identity,
                        revision: generation,
                        fingerprint: fingerprint.clone(),
                        collector: None,
                        observers_installed: false,
                        pending: true,
                        removed: false,
                    });
            if active.identity != *identity
                && let Some(collector) = &active.collector
            {
                collector.request_stop();
            }
            if replaced || active.identity != *identity {
                active.observers_installed = false;
            }
            active.identity = *identity;
            active.revision = generation;
            active.fingerprint = fingerprint.clone();
            active.pending = true;
            active.removed = false;
            match active
                .collector
                .as_ref()
                .map(AsyncDecisionCollector::status)
            {
                Some(CollectorStatus::Failed(error)) => {
                    eprintln!(
                        "vnet-helper: decision listener for {} failed: {error}",
                        present.name
                    );
                    active.collector.take();
                }
                Some(CollectorStatus::Stopped) => {
                    active.collector.take();
                }
                Some(CollectorStatus::Stopping) => return Ok(()),
                _ => {}
            }
            let collector = match &active.collector {
                Some(collector) => collector,
                None => {
                    let config = CollectorConfig {
                        group: audit.group,
                        host_id: "local".into(),
                        network_id: present.name.clone(),
                        applied_revision: generation,
                        enforcement_fingerprint: fingerprint.clone(),
                        ..CollectorConfig::default()
                    };
                    active.collector = Some(
                        AsyncDecisionCollector::start_in_network_namespace(
                            &vnet_dataplane::router_namespace_name(&present.name),
                            audit.store.clone(),
                            config,
                        )
                        .map_err(|e| e.to_string())?,
                    );
                    return Ok(());
                }
            };
            if let Err(error) = collector.update_context(generation, fingerprint.clone()) {
                collector.request_stop();
                return Err(error.to_string());
            }
            if !collector.is_ready_for(generation, fingerprint) {
                return Ok(());
            }
            // The network writer serializes observer transactions for this
            // router, so we can release the collector map lock while nft runs.
            // Reserve cleanup before releasing the map in case shutdown begins.
            let previously_installed = active.observers_installed;
            active.observers_installed = true;
            drop(collectors);
            let result = writer.update_decision_capture(
                &present.config,
                &present.endpoints,
                &present.endpoints,
                &[],
                Some(vnet_dataplane::DecisionCaptureConfig {
                    group: audit.group,
                    generation,
                }),
                (fingerprint, *identity),
            );
            let mut collectors = self
                .decision_collectors
                .lock()
                .expect("helper decision collector map poisoned");
            if let Some(active) = collectors.get_mut(&present.name) {
                if result.is_ok() {
                    active.pending = false;
                } else {
                    active.observers_installed = previously_installed;
                    if let Some(collector) = &active.collector {
                        collector.request_stop();
                    }
                }
            }
            result.map_err(|error| error.to_string())
        }

        // A helper request can finish before its listener or new context is ready.
        // Finish only the observational transaction against the acknowledged snapshot.
        fn retry_decision_collectors(&self, audit: &HelperDecisionAudit) {
            let networks = {
                let mut collectors = self
                    .decision_collectors
                    .lock()
                    .expect("helper decision collector map poisoned");
                collectors.retain(|_, active| {
                    !active.removed
                        || active.collector.as_ref().is_some_and(|collector| {
                            !matches!(
                                collector.status(),
                                CollectorStatus::Failed(_) | CollectorStatus::Stopped
                            )
                        })
                });
                collectors
                    .iter()
                    .filter(|(_, active)| {
                        !active.removed
                            && (active.pending
                                || active
                                    .collector
                                    .as_ref()
                                    .is_some_and(|collector| !collector.is_running()))
                    })
                    .map(|(name, _)| name.clone())
                    .collect::<Vec<_>>()
            };
            for network in networks {
                if let Err(error) = self.retry_decision_capture(&network, audit) {
                    eprintln!(
                        "vnet-helper: could not refresh decision capture for {network}: {error}"
                    );
                }
            }
        }

        fn retry_decision_capture(
            &self,
            network: &str,
            audit: &HelperDecisionAudit,
        ) -> Result<(), String> {
            let writer = NetworkWriter::acquire(network).map_err(|e| e.to_string())?;
            let _publication = self.publication.acquire().map_err(|e| e.to_string())?;
            let Some(DesiredState::Present(present)) = self
                .store
                .desired_state(network)
                .map_err(|e| e.to_string())?
            else {
                return Ok(());
            };
            if present
                .endpoints
                .iter()
                .any(|endpoint| endpoint.attachment == vnet_core::EndpointAttachment::VmTap)
            {
                self.require_local_authority()
                    .map_err(|e| format!("{e:?}"))?;
            }
            let Some((generation, verified)) = self
                .decision_collectors
                .lock()
                .expect("helper decision collector map poisoned")
                .get(network)
                .filter(|s| !s.removed)
                .map(|s| (s.revision, (s.identity, s.fingerprint.clone())))
            else {
                return Ok(());
            };
            if u64::try_from(present.revision) != Ok(generation)
                || !self
                    .store
                    .reconciliation_status(network)
                    .map_err(|e| e.to_string())?
                    .is_some_and(|s| {
                        s.status == "applied" && s.applied_revision == Some(present.revision)
                    })
            {
                return Ok(());
            }
            if writer
                .existing_decision_capture_namespace_identity()
                .map_err(|e| e.to_string())?
                != Some(verified.0)
                || writer
                    .enforcement_fingerprint(&present.config)
                    .map_err(|e| e.to_string())?
                    != verified.1
            {
                return Ok(());
            }
            self.update_capture(&writer, &present, audit, generation, &verified, false)
        }

        fn stop_decision_collector(&self, network: &str) {
            if let Some(active) = self
                .decision_collectors
                .lock()
                .expect("helper decision collector map poisoned")
                .get_mut(network)
            {
                active.removed = true;
                active.observers_installed = false;
                if let Some(collector) = &active.collector {
                    collector.request_stop();
                }
            }
        }

        fn shutdown_decision_collectors(&self) {
            let active = {
                let mut collectors = self
                    .decision_collectors
                    .lock()
                    .expect("helper decision collector map poisoned");
                self.decision_audit_shutting_down
                    .store(true, Ordering::Release);
                std::mem::take(&mut *collectors)
            };
            for (network, mut active) in active {
                if active.observers_installed
                    && let Err(error) = NetworkWriter::acquire(&network)
                        .and_then(|writer| writer.clear_decision_capture())
                {
                    eprintln!(
                        "vnet-helper: could not remove decision capture rules for `{network}` during shutdown: {error}"
                    );
                }
                if let Some(mut collector) = active.collector.take() {
                    collector.stop_and_join();
                }
            }
        }

        fn require_local(&self) -> Result<(), WorkloadError> {
            self.require_local_authority().map_err(|e| match e {
                ProtocolError::RemoteOwned => WorkloadError::RemoteOwned,
                _ => WorkloadError::Internal,
            })
        }

        fn require_local_authority(&self) -> Result<(), ProtocolError> {
            if self
                .store
                .authority_controller()
                .map_err(|_| ProtocolError::Internal)?
                .is_some()
            {
                return Err(ProtocolError::RemoteOwned);
            }
            Ok(())
        }

        fn cleanup_locked(
            &self,
            endpoint: &Endpoint,
            writer: &NetworkWriter<'_>,
        ) -> Result<(), WorkloadError> {
            self.require_local()?;
            if self
                .store
                .request_removal_if_incarnation(endpoint)
                .map_err(|_| WorkloadError::CleanupFailed)?
            {
                self.reconcile_locked(&endpoint.network, writer)
                    .map_err(|_| WorkloadError::CleanupFailed)?;
                return Ok(());
            }
            // Namespace, resolver and link names are derived from network/name.
            // A replacement may own them even if it is already pending deletion.
            let replaced =
                |other: &Endpoint| other.name == endpoint.name && other.id != endpoint.id;
            let state = self
                .store
                .desired_state(&endpoint.network)
                .map_err(|_| WorkloadError::CleanupFailed)?;
            let replacement = match state {
                Some(DesiredState::Present(s)) => {
                    s.endpoints.iter().chain(&s.removed_endpoints).any(replaced)
                }
                Some(DesiredState::Removed(s)) => s.endpoints.iter().any(replaced),
                None => false,
            };
            if !replacement {
                writer
                    .remove_endpoint(endpoint)
                    .map_err(|_| WorkloadError::CleanupFailed)?;
            }
            Ok(())
        }

        fn cleanup_session(&self, session: &RunSession) -> Result<(), WorkloadError> {
            let endpoint = &session.endpoint;
            let writer = NetworkWriter::acquire(&endpoint.network)
                .map_err(|_| WorkloadError::CleanupFailed)?;
            let _publication = self
                .publication
                .acquire()
                .map_err(|_| WorkloadError::CleanupFailed)?;
            self.finish_locked(session, &writer)
        }

        fn finish_locked(
            &self,
            session: &RunSession,
            writer: &NetworkWriter<'_>,
        ) -> Result<(), WorkloadError> {
            self.cleanup_locked(&session.endpoint, writer)?;
            self.store
                .clear_run_session(&session.invocation_id)
                .map_err(|_| WorkloadError::CleanupFailed)
        }

        fn recover_runs(&self) -> io::Result<()> {
            for observed in self.store.active_run_sessions().map_err(io::Error::other)? {
                let writer =
                    NetworkWriter::acquire(&observed.endpoint.network).map_err(io::Error::other)?;
                let _publication = self.publication.acquire()?;
                // An existing helper can attach a child while a competing
                // startup waits for its launch writer. Re-read under both locks.
                let Some(session) = self
                    .store
                    .run_session(&observed.invocation_id)
                    .map_err(io::Error::other)?
                else {
                    continue;
                };
                if session.endpoint != observed.endpoint {
                    return Err(io::Error::other(
                        "run intent changed endpoint during recovery",
                    ));
                }
                if crate::run::recorded_child_alive(&session)? {
                    return Err(io::Error::other(format!(
                        "workload for invocation {} is still alive",
                        session.invocation_id
                    )));
                }
                self.finish_locked(&session, &writer)
                    .map_err(io::Error::other)?;
            }
            Ok(())
        }

        fn launch(
            &self,
            peer: &PeerIdentity,
            run: &RunWorkload,
        ) -> Result<crate::run::StartedWorkload, WorkloadError> {
            use WorkloadError::*;
            if ![&run.network, &run.subnet, &run.endpoint]
                .into_iter()
                .all(|n| valid_network(n))
                || !Path::new(&run.cwd).is_absolute()
            {
                return Err(InvalidRequest);
            }
            let writer =
                NetworkWriter::acquire(&run.network).map_err(|err| {
                    match map_writer_error(err) {
                        ProtocolError::RemoteOwned => RemoteOwned,
                        _ => ReconcileFailed,
                    }
                })?;
            let _publication = self.publication.acquire().map_err(|_| Internal)?;
            self.require_local()?;
            let state = self
                .store
                .desired_state(&run.network)
                .map_err(|_| InvalidDesiredState)?;
            let Some(state) = state else {
                return Err(NetworkAbsent);
            };
            let DesiredState::Present(present) = &state else {
                return Err(NetworkAbsent);
            };
            validate_desired_state(&run.network, &state).map_err(|_| InvalidDesiredState)?;
            vnet_dataplane::validate_endpoints(&present.config, &present.endpoints)
                .map_err(|_| InvalidDesiredState)?;
            peer.revalidate().map_err(|_| Unauthorized)?;
            let id = fs::read_to_string("/proc/sys/kernel/random/uuid").map_err(|_| Internal)?;
            let mut session = self
                .store
                .create_endpoint_for_run(&run.network, &run.subnet, &run.endpoint, id.trim().into())
                .map_err(|_| InvalidRequest)?;
            let launch = (|| {
                self.reconcile_locked(&run.network, &writer)
                    .map_err(|_| ReconcileFailed)?;
                let namespace = fs::File::open(
                    Path::new("/run/netns")
                        .join(vnet_dataplane::endpoint_namespace(&session.endpoint)),
                )
                .map_err(|_| LaunchFailed)?;
                let (streams, stdio) =
                    crate::run::Streams::open(run.interactive).map_err(|_| LaunchFailed)?;
                let prepared =
                    crate::trampoline::prepare(peer, &namespace, run, stdio).map_err(|err| {
                        eprintln!("vnet-helper: could not prepare workload: {err}");
                        LaunchFailed
                    })?;
                let process =
                    crate::run::process_identity(prepared.id()).map_err(|_| LaunchFailed)?;
                self.store
                    .attach_run_process(&session, &process)
                    .map_err(|_| Internal)?;
                session.process = Some(process);
                // The trampoline is still blocked on its private ACK pipe.
                // Contain it before Prepared::start() permits user code to exec.
                let cgroup =
                    crate::cgroup::RunCgroup::attach(prepared.id(), &session.invocation_id)
                        .map_err(|error| {
                            eprintln!("vnet-helper: cannot contain local workload: {error}");
                            LaunchFailed
                        })?;
                let child = prepared.start().map_err(|_| ExecFailed)?;
                Ok((child, streams, cgroup))
            })();
            match launch {
                Ok((child, streams, cgroup)) => Ok(crate::run::StartedWorkload {
                    child,
                    streams,
                    session,
                    cgroup,
                }),
                Err(err) => {
                    self.finish_locked(&session, &writer)?;
                    Err(err)
                }
            }
        }

        fn run_workload(
            &self,
            stream: &mut UnixStream,
            peer: &PeerIdentity,
            run: RunWorkload,
        ) -> io::Result<()> {
            // Keep a worker available to reconcile endpoints while long-running
            // workloads occupy the other workers.
            let Some(_slot) = self
                .workload_slots
                .iter()
                .find_map(|slot| slot.try_lock().ok())
            else {
                return crate::run::send(
                    stream,
                    &WorkloadFrame::StartError(WorkloadError::LaunchFailed),
                );
            };
            match self.launch(peer, &run) {
                Ok(started) => {
                    crate::run::supervise(stream, started, |session| self.cleanup_session(session))
                }
                Err(error) => crate::run::send(stream, &WorkloadFrame::StartError(error)),
            }
        }

        fn reconcile_overlay(&self, network: &str) -> Result<Receipt, ProtocolError> {
            self.reconcile_overlay_with_change(network, &mut || Ok(()), false)
                .map(|(receipt, _)| receipt)
        }

        /// Retire a configured overlay before its router namespace is deleted.
        /// The caller holds the network writer and publication locks in that order.
        fn retire_overlay_locked(&self, network: &str) -> Result<(), ProtocolError> {
            let Some(profile) = self.overlays.iter().find(|p| p.network == network) else {
                return Ok(());
            };
            let namespace =
                vnet_overlay::NamespaceName::new(vnet_dataplane::router_namespace_name(network))
                    .map_err(|_| ProtocolError::InvalidDesiredState)?;
            let context = vnet_overlay::OverlayContext::new(
                vnet_overlay::InterfaceName::new(profile.interface.clone())
                    .map_err(|_| ProtocolError::InvalidDesiredState)?,
                Some(namespace),
                254,
            )
            .with_socket_namespace(vnet_overlay::SocketNamespace::Root)
            .with_owner(
                vnet_overlay::NodeIdentity::new(&profile.identity)
                    .map_err(|_| ProtocolError::InvalidDesiredState)?,
            );
            vnet_overlay::LinuxBackend::new()
                .retire_member(&context)
                .map_err(|_| ProtocolError::ReconcileFailed)
        }

        fn reconcile_overlay_with_change(
            &self,
            network: &str,
            before_change: &mut impl FnMut() -> Result<(), ProtocolError>,
            retire_stale_key: bool,
        ) -> Result<(Receipt, bool), ProtocolError> {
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
            // Authorization reads and dataplane mutations share the network
            // writer -> publication lock order. This denial-only precheck is
            // deliberately inside both locks so concurrent enrollment cannot
            // produce a stale rejection.
            reject_manual_unenrolled_overlay(
                &self.store,
                identity_store,
                network,
                &profile.identity,
                retire_stale_key,
            )?;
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
            let state = match current_desired_state(&self.store, network) {
                Ok(state) => state,
                Err(ProtocolError::NetworkAbsent) => {
                    // Network deletion retires the owned interface while its
                    // namespace and locks still exist. Once desired state is
                    // gone there is no live namespace left for this profile.
                    return Ok((
                        Receipt {
                            revision: 0,
                            status: ReconcileStatus::Removed,
                            vm_endpoint: None,
                        },
                        false,
                    ));
                }
                Err(error) => return Err(error),
            };
            validate_desired_state(network, &state)?;
            if !matches!(state, DesiredState::Present(_)) {
                let mut backend = LinuxBackend::new();
                let changed = backend
                    .member_present(&context)
                    .map_err(|_| ProtocolError::ReconcileFailed)?;
                if changed {
                    before_change()?;
                }
                backend
                    .retire_member(&context)
                    .map_err(|_| ProtocolError::ReconcileFailed)?;
                return Ok((
                    Receipt {
                        revision: state.revision(),
                        // The network remains present; a revoked local overlay
                        // membership is an applied reconciliation of that state.
                        // Preserve the manual CLI receipt contract.
                        status: ReconcileStatus::Applied,
                        vm_endpoint: None,
                    },
                    changed,
                ));
            }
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
            let local_identity_not_active = matches!(
                &desired,
                Err(vnet_identity::OverlayBridgeError::LocalIdentityNotActive(_))
            );
            let local_identity_inactive = local_identity_not_active
                && Self::local_membership_requires_retirement(
                    identity_store,
                    network,
                    &profile.identity,
                    &public_key,
                    retire_stale_key,
                )
                .map_err(|_| ProtocolError::Internal)?;
            let missing_membership = local_identity_not_active
                && !identity_store
                    .membership_exists(network, &profile.identity)
                    .map_err(|_| ProtocolError::Internal)?;
            let local_key_rotated = retire_stale_key
                && matches!(
                    &desired,
                    Err(vnet_identity::OverlayBridgeError::LocalKeyMismatch)
                );
            if local_identity_inactive || local_key_rotated {
                let mut backend = LinuxBackend::new();
                let changed = backend
                    .member_present(&context)
                    .map_err(|_| ProtocolError::ReconcileFailed)?;
                if missing_membership && retire_stale_key {
                    let profile_key = (network.to_owned(), profile.identity.clone());
                    let already_retired = self
                        .retired_overlay_memberships
                        .lock()
                        .expect("retired overlay membership mutex poisoned")
                        .contains(&profile_key);
                    match missing_membership_cleanup(retire_stale_key, changed, already_retired) {
                        MissingMembershipCleanup::RejectUnownedProfile => {
                            return Err(ProtocolError::InvalidDesiredState);
                        }
                        MissingMembershipCleanup::AlreadyRetired => {
                            return Ok((
                                Receipt {
                                    revision: state.revision(),
                                    status: ReconcileStatus::Applied,
                                    vm_endpoint: None,
                                },
                                false,
                            ));
                        }
                        MissingMembershipCleanup::RetireOwnedMember => {}
                    }
                }
                if local_key_rotated && !changed {
                    // With no receipt-owned tunnel left to retire, a key
                    // mismatch remains an invalid profile and must be visible
                    // as a failed watcher attempt until the profile is updated.
                    return Err(ProtocolError::InvalidDesiredState);
                }
                if changed {
                    before_change()?;
                }
                backend
                    .retire_member(&context)
                    .map_err(|_| ProtocolError::ReconcileFailed)?;
                if missing_membership && retire_stale_key {
                    self.retired_overlay_memberships
                        .lock()
                        .expect("retired overlay membership mutex poisoned")
                        .insert((network.to_owned(), profile.identity.clone()));
                }
                return Ok((
                    Receipt {
                        revision: state.revision(),
                        // Revocation or credential rotation closes only the
                        // receipt-owned overlay while the network remains present.
                        status: ReconcileStatus::Applied,
                        vm_endpoint: None,
                    },
                    changed,
                ));
            }
            let desired = desired
                .map_err(|_| ProtocolError::InvalidDesiredState)?
                .with_mtu(profile.mtu)
                .map_err(|_| ProtocolError::InvalidDesiredState)?;
            let mut backend = LinuxBackend::new();
            let changed = !vnet_overlay::is_applied(&mut backend, &desired)
                .map_err(|_| ProtocolError::ReconcileFailed)?;
            if changed {
                before_change()?;
                vnet_overlay::reconcile(&mut backend, &desired)
                    .map_err(|_| ProtocolError::ReconcileFailed)?;
            }
            drop(writer);
            Ok((
                Receipt {
                    revision: state.revision(),
                    status: ReconcileStatus::Applied,
                    vm_endpoint: None,
                },
                changed,
            ))
        }

        fn local_membership_requires_retirement(
            identity_store: &IdentityStore,
            network: &str,
            identity: &str,
            public_key: &vnet_overlay::PublicKey,
            allow_missing_membership: bool,
        ) -> Result<bool, vnet_identity::IdentityError> {
            if !identity_store.membership_exists(network, identity)? {
                // Only the automatic watcher retires a deleted membership.
                // Manual reconciliation treats an un-enrolled profile as a
                // configuration error. The backend still verifies the exact
                // receipt owner and namespace before removing anything.
                return Ok(allow_missing_membership);
            }
            identity_store.inactive_membership_key(network, identity, public_key)
        }

        fn handle(&self, stream: &mut UnixStream, allowed: &[u32]) -> io::Result<()> {
            stream.set_nonblocking(true)?;
            // Read the bounded frame before replying so a client cannot receive an
            // early denial while it is still writing.
            let body = match read_request_frame(stream) {
                Ok(body) => body,
                Err(_) => {
                    return send(
                        stream,
                        response(String::new(), Err(ProtocolError::InvalidRequest)),
                    );
                }
            };
            let peer = PeerIdentity::capture(stream, allowed).and_then(|peer| {
                peer.revalidate()?;
                Ok(peer)
            });
            let request = decode_request(&body);
            if let Ok(Request {
                version,
                request_id,
                operation: Operation::RunWorkload(run),
            }) = request
            {
                let error = if peer.is_err() {
                    WorkloadError::Unauthorized
                } else if version != VERSION {
                    WorkloadError::UnsupportedVersion
                } else if !valid_request_id(&request_id) {
                    WorkloadError::InvalidRequest
                } else {
                    return self.run_workload(stream, &peer?, run);
                };
                return crate::run::send(stream, &WorkloadFrame::StartError(error));
            }
            if peer.is_err() {
                return send(
                    stream,
                    response(String::new(), Err(ProtocolError::Unauthorized)),
                );
            }
            let request: Request = match request {
                Ok(request) => request,
                Err(_) => {
                    return send(
                        stream,
                        response(String::new(), Err(ProtocolError::InvalidRequest)),
                    );
                }
            };
            let actor_uid = peer
                .as_ref()
                .expect("peer authentication checked")
                .credentials()
                .0;
            let request_id = request.request_id.clone();
            let result = if request.version != VERSION {
                Err(ProtocolError::UnsupportedVersion)
            } else if !valid_request_id(&request.request_id) {
                Err(ProtocolError::InvalidRequest)
            } else {
                match request.operation {
                    Operation::VmAttach(request) => {
                        self.vm_attach(&request, libvirt_vm::inspect_system_domain)
                    }
                    Operation::VmDetach(request) => {
                        self.vm_detach(&request, libvirt_vm::inspect_system_domain)
                    }
                    Operation::ReconcileNetwork { network } if valid_network(&network) => {
                        self.reconcile_audited(actor_uid, &request_id, &network)
                    }
                    Operation::ReconcileOverlay { network } if valid_network(&network) => {
                        self.overlay_reconcile_audited(actor_uid, &request_id, &network)
                    }
                    _ => Err(ProtocolError::InvalidRequest),
                }
            };
            send(stream, response(request.request_id, result))
        }
    }

    fn reject_manual_unenrolled_overlay(
        store: &Store,
        identity_store: &IdentityStore,
        network: &str,
        identity: &str,
        retire_stale_key: bool,
    ) -> Result<(), ProtocolError> {
        if retire_stale_key {
            return Ok(());
        }
        let desired = store
            .desired_state(network)
            .map_err(|_| ProtocolError::Internal)?;
        if matches!(desired, Some(DesiredState::Present(_)))
            && !identity_store
                .membership_exists(network, identity)
                .map_err(|_| ProtocolError::Internal)?
        {
            // Manual reconciliation cannot retire an interface for a profile
            // with no enrolled membership. Reject before acquiring or probing
            // privileged dataplane state so the result is deterministic.
            return Err(ProtocolError::InvalidDesiredState);
        }
        Ok(())
    }

    fn valid_network(network: &str) -> bool {
        vnet_core::validate_name(network).is_ok()
    }

    fn valid_request_id(id: &str) -> bool {
        !id.is_empty() && id.len() <= 128 && !id.chars().any(char::is_control)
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

    fn next_overlay_retry(delay: Duration) -> Duration {
        (delay * 2).min(OVERLAY_RETRY_MAX)
    }

    fn start_overlay_watcher(
        service: std::sync::Arc<Service>,
        shutdown: std::sync::Arc<AtomicBool>,
    ) -> io::Result<Option<std::thread::JoinHandle<()>>> {
        let networks: Vec<String> = service
            .overlays
            .iter()
            .filter(|profile| profile.automatic_reconcile)
            .map(|profile| profile.network.clone())
            .collect();
        if networks.is_empty() {
            return Ok(None);
        }
        let watcher = std::thread::Builder::new()
            .name("vnet-overlay-watch".into())
            .spawn(move || {
                use std::sync::atomic::{AtomicU64, Ordering};
                static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);
                let now = Instant::now();
                let mut schedules: Vec<_> = networks
                    .into_iter()
                    .map(|network| (network, now, OVERLAY_RETRY_INITIAL))
                    .collect();
                loop {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let now = Instant::now();
                    for (network, next_attempt, retry_delay) in &mut schedules {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        if now < *next_attempt {
                            continue;
                        }
                        let sequence = REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
                        let request_id = format!("overlay-watch-{}-{sequence}", std::process::id());
                        match service.overlay_watch_once(network, &request_id) {
                            Ok(()) => {
                                *retry_delay = OVERLAY_RETRY_INITIAL;
                                *next_attempt = now + OVERLAY_WATCH_INTERVAL;
                            }
                            Err(error) => {
                                eprintln!(
                                    "vnet-helper: automatic overlay reconciliation failed for `{network}`: {error:?}"
                                );
                                *next_attempt = now + *retry_delay;
                                *retry_delay = next_overlay_retry(*retry_delay);
                            }
                        }
                    }
                    for _ in 0..10 {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            })?;
        Ok(Some(watcher))
    }

    fn prepare_identity_database(
        path: &Path,
        operator_gid: u32,
        allowed_uids: &[u32],
    ) -> io::Result<IdentityStore> {
        let directory_guard = OperatorDatabaseDirectory::freeze(path, operator_gid)?;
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
            match open_identity_sidecar(&sidecar) {
                Ok(file) => {
                    let sidecar_meta = file.metadata()?;
                    if !sidecar_meta.file_type().is_file()
                        || sidecar_meta.nlink() != 1
                        || !(allowed_uids.contains(&sidecar_meta.uid()) || sidecar_meta.uid() == 0)
                        || sidecar_meta.gid() != operator_gid
                        || sidecar_meta.mode() & 0o7777 != 0o600
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "identity database sidecar changed during initialization",
                        ));
                    }
                    if unsafe {
                        libc::fchown(
                            std::os::fd::AsRawFd::as_raw_fd(&file),
                            meta.uid(),
                            meta.gid(),
                        )
                    } != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if unsafe { libc::fchmod(std::os::fd::AsRawFd::as_raw_fd(&file), 0o600) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        directory_guard.restore()?;
        Ok(store)
    }

    fn open_identity_sidecar(path: &Path) -> io::Result<fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        // Pin privileged metadata changes to a regular file descriptor; never follow a
        // sidecar symlink that an operator can swap in the writable database directory.
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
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
        if crate::trampoline::internal_mode() {
            return crate::trampoline::enter();
        }
        vnet_dataplane::restrict_helper_utilities();
        // Keep SQLite WAL/SHM sidecars writable by the trusted operator group,
        // while preventing access by other local users. The DB parent is setgid.
        unsafe {
            libc::umask(0o007);
        }
        let args = Args::parse();
        let directory_guard = OperatorDatabaseDirectory::freeze(&args.database, args.socket_gid)?;
        let database = canonical_database(&args.database, args.socket_gid, &args.allowed_uids)?;
        let store = Store::open_existing(&database).map_err(|e| io::Error::other(e.to_string()))?;
        directory_guard.restore()?;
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
        let decision_audit = match args.decision_audit_db {
            Some(path) => {
                if !(1..=32).contains(&args.decision_audit_group) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "decision-audit group must be in 1..=32",
                    ));
                }
                Some(HelperDecisionAudit {
                    store: DecisionStore::open(path, Retention::default())
                        .map_err(|error| io::Error::other(error.to_string()))?,
                    group: args.decision_audit_group,
                })
            }
            None => None,
        };
        let publication = PublicationLock::for_database_in_group(&database, args.socket_gid)?;
        // Create and validate the shared sidecar before unprivileged CLI writers
        // can attempt their first mutation. Keep the lock file persistent.
        drop(publication.acquire()?);
        let service = std::sync::Arc::new(Service {
            store,
            publication,
            identity_store,
            overlays,
            decision_audit,
            decision_collectors: std::sync::Mutex::new(HashMap::new()),
            decision_audit_shutting_down: AtomicBool::new(false),
            retired_overlay_memberships: Default::default(),
            workload_slots: Default::default(),
            #[cfg(test)]
            skip_dataplane_reconcile: false,
        });
        service.recover_runs()?;
        let listener = prepare_socket(&args.socket, args.socket_gid)?;
        if let Some(path) = &args.docker_socket {
            let docker_listener = docker::prepare_docker_socket(path)?;
            let docker_service = std::sync::Arc::clone(&service);
            std::thread::Builder::new()
                .name("vnet-docker-plugin".into())
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(error) => {
                            eprintln!("vnet-helper: Docker runtime failed: {error}");
                            std::process::exit(1);
                        }
                    };
                    if let Err(error) =
                        runtime.block_on(docker::serve(docker_listener, docker_service))
                    {
                        eprintln!("vnet-helper: Docker listener failed: {error}");
                        std::process::exit(1);
                    }
                })?;
        }
        use std::sync::Arc;
        let shutdown = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&shutdown))?;
        signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&shutdown))?;
        let overlay_watcher =
            start_overlay_watcher(std::sync::Arc::clone(&service), Arc::clone(&shutdown))?;
        listener.set_nonblocking(true)?;
        // Bound simultaneous requests, including partial initial frames. Each
        // worker remains the Linux parent thread of its trampoline until reap.
        std::thread::scope(|scope| {
            if let Some(audit) = &service.decision_audit {
                scope.spawn(|| {
                    while !shutdown.load(Ordering::Acquire) {
                        service.retry_decision_collectors(audit);
                        std::thread::sleep(Duration::from_millis(250));
                    }
                });
            }
            for _ in 0..CONNECTION_WORKERS {
                let shutdown = Arc::clone(&shutdown);
                let service = std::sync::Arc::clone(&service);
                let allowed_uids = &args.allowed_uids;
                let listener = &listener;
                scope.spawn(move || {
                    while !shutdown.load(Ordering::Relaxed) {
                        let (mut stream, _) = match listener.accept() {
                            Ok(connection) => connection,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(20));
                                continue;
                            }
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                            Err(error) => {
                                eprintln!("vnet-helper: socket accept failed: {error}");
                                std::thread::sleep(Duration::from_millis(50));
                                continue;
                            }
                        };
                        if let Err(error) = service.handle(&mut stream, allowed_uids) {
                            eprintln!("vnet-helper: connection failed: {error}");
                        }
                    }
                });
            }
        });
        shutdown.store(true, Ordering::Release);
        if let Some(watcher) = overlay_watcher {
            watcher
                .join()
                .map_err(|_| io::Error::other("automatic overlay watcher panicked"))?;
        }
        service.shutdown_decision_collectors();
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;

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
        fn rejects_invalid_network_names() {
            assert!(valid_network("blue-net"));
            assert!(!valid_network("../etc"));
            assert!(!valid_network(""));
        }

        #[test]
        fn overlay_automatic_reconcile_is_opt_in_and_retries_are_bounded() {
            let defaulted: OverlayFile = toml::from_str(
                r#"[[overlays]]
network = "blue"
identity = "router-west"
private_key_file = "/etc/vnet/key"
addresses = ["10.90.0.1/32"]
listen_port = 51820
"#,
            )
            .unwrap();
            assert!(!defaulted.overlays[0].automatic_reconcile);

            let enabled: OverlayFile = toml::from_str(
                r#"[[overlays]]
network = "blue"
identity = "router-west"
private_key_file = "/etc/vnet/key"
addresses = ["10.90.0.1/32"]
listen_port = 51820
automatic_reconcile = true
"#,
            )
            .unwrap();
            assert!(enabled.overlays[0].automatic_reconcile);

            assert_eq!(
                next_overlay_retry(OVERLAY_RETRY_INITIAL),
                Duration::from_secs(2)
            );
            assert_eq!(
                next_overlay_retry(Duration::from_secs(32)),
                OVERLAY_RETRY_MAX
            );
            assert_eq!(next_overlay_retry(OVERLAY_RETRY_MAX), OVERLAY_RETRY_MAX);
        }

        #[test]
        fn deleted_local_membership_selects_only_watcher_receipt_cleanup() {
            const KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
            let identity_store = IdentityStore::in_memory().unwrap();
            let key = vnet_overlay::PrivateKey::parse(KEY).unwrap();
            let public_key = key.public_key();
            let token = identity_store
                .issue_enrollment(
                    "blue",
                    "router-west",
                    &["10.90.0.0/24".parse().unwrap()],
                    100,
                )
                .unwrap();
            identity_store
                .enroll(&token.secret, public_key.as_str(), 1)
                .unwrap();

            assert!(
                !Service::local_membership_requires_retirement(
                    &identity_store,
                    "blue",
                    "router-west",
                    &public_key,
                    false,
                )
                .unwrap()
            );
            assert!(
                Service::local_membership_requires_retirement(
                    &identity_store,
                    "green",
                    "router-west",
                    &public_key,
                    true,
                )
                .unwrap()
            );
            assert!(
                !Service::local_membership_requires_retirement(
                    &identity_store,
                    "green",
                    "router-west",
                    &public_key,
                    false,
                )
                .unwrap()
            );

            identity_store.revoke("router-west").unwrap();
            assert!(
                Service::local_membership_requires_retirement(
                    &identity_store,
                    "blue",
                    "router-west",
                    &public_key,
                    false,
                )
                .unwrap()
            );
            let wrong_key =
                vnet_overlay::PrivateKey::parse("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
                    .unwrap()
                    .public_key();
            assert!(
                !Service::local_membership_requires_retirement(
                    &identity_store,
                    "blue",
                    "router-west",
                    &wrong_key,
                    true,
                )
                .unwrap()
            );
        }

        #[test]
        fn missing_membership_requires_owned_member_and_remembers_cleanup() {
            assert_eq!(
                missing_membership_cleanup(true, false, false),
                MissingMembershipCleanup::RejectUnownedProfile
            );
            assert_eq!(
                missing_membership_cleanup(true, true, false),
                MissingMembershipCleanup::RetireOwnedMember
            );
            assert_eq!(
                missing_membership_cleanup(true, false, true),
                MissingMembershipCleanup::AlreadyRetired
            );
            assert_eq!(
                missing_membership_cleanup(false, true, false),
                MissingMembershipCleanup::RejectUnownedProfile
            );
        }

        #[test]
        fn manual_overlay_reconcile_rejects_an_un_enrolled_local_identity() {
            let network = format!("manual-unenrolled-{}", std::process::id());
            let store = Store::in_memory().unwrap();
            store.apply(&network_config(&network)).unwrap();
            let identity_store = IdentityStore::in_memory().unwrap();
            assert_eq!(
                reject_manual_unenrolled_overlay(
                    &store,
                    &identity_store,
                    &network,
                    "not-enrolled",
                    false,
                )
                .unwrap_err(),
                ProtocolError::InvalidDesiredState
            );
            assert_eq!(
                reject_manual_unenrolled_overlay(
                    &store,
                    &identity_store,
                    &network,
                    "not-enrolled",
                    true,
                ),
                Ok(())
            );
        }

        #[test]
        #[ignore = "requires root-owned /run/vnet-writers; covered by privileged helper integration"]
        fn manual_overlay_service_rejects_unenrolled_identity_under_locks() {
            let network = format!("manual-unenrolled-service-{}", std::process::id());
            let store = Store::in_memory().unwrap();
            store.apply(&network_config(&network)).unwrap();
            let identity_store = IdentityStore::in_memory().unwrap();
            let service = Service {
                store,
                publication: PublicationLock::default(),
                identity_store: Some(identity_store),
                overlays: vec![OverlayProfile {
                    network: network.clone(),
                    identity: "not-enrolled".into(),
                    private_key_file: PathBuf::from("/unused/until-authorized"),
                    addresses: vec![],
                    listen_port: 51820,
                    mtu: 1420,
                    interface: "vnet-wg0".into(),
                    automatic_reconcile: false,
                }],
                decision_audit: None,
                decision_collectors: Default::default(),
                decision_audit_shutting_down: AtomicBool::new(false),
                retired_overlay_memberships: Default::default(),
                workload_slots: Default::default(),
                skip_dataplane_reconcile: true,
            };
            assert_eq!(
                service
                    .reconcile_overlay_with_change(&network, &mut || Ok(()), false)
                    .unwrap_err(),
                ProtocolError::InvalidDesiredState
            );
        }

        fn service_with_decision_audit(store: Store, audit: HelperDecisionAudit) -> Service {
            Service {
                store,
                publication: PublicationLock::default(),
                identity_store: None,
                overlays: Vec::new(),
                decision_audit: Some(audit),
                decision_collectors: Default::default(),
                decision_audit_shutting_down: AtomicBool::new(false),
                retired_overlay_memberships: Default::default(),
                workload_slots: Default::default(),
                skip_dataplane_reconcile: false,
            }
        }

        #[test]
        #[ignore = "requires root, network namespaces, nftables and NFLOG"]
        fn helper_repairs_decision_observers_without_replacing_verified_policy() {
            let network = format!("audit-repair-{}", std::process::id());
            struct Cleanup<'a>(&'a str);
            impl Drop for Cleanup<'_> {
                fn drop(&mut self) {
                    let _ = vnet_dataplane::remove_network(self.0, &[]);
                }
            }
            let _cleanup = Cleanup(&network);
            let config = network_config(&network);
            let store = Store::in_memory().unwrap();
            store.apply(&config).unwrap();
            let audit = HelperDecisionAudit {
                store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                group: 21,
            };
            let service = service_with_decision_audit(store, audit.clone());
            let router = vnet_dataplane::router_namespace_name(&network);
            let writer = NetworkWriter::acquire(&network).unwrap();
            writer.reconcile(&config, &[]).unwrap();
            let mut blocker = vnet_decision_audit::DecisionCollector::start_in_network_namespace(
                &router,
                audit.store,
                CollectorConfig {
                    group: audit.group,
                    network_id: network.clone(),
                    host_id: "test".into(),
                    applied_revision: 1,
                    enforcement_fingerprint: writer.enforcement_fingerprint(&config).unwrap(),
                    ..CollectorConfig::default()
                },
            )
            .unwrap();
            drop(writer);

            assert_eq!(
                service.reconcile(&network).unwrap().status,
                ReconcileStatus::Applied
            );
            let table_handle = || {
                let output = std::process::Command::new("ip")
                    .args([
                        "netns", "exec", &router, "nft", "-a", "-j", "list", "table", "inet",
                        "vnet",
                    ])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                let inventory: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                inventory["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find_map(|row| row["table"]["handle"].as_u64())
                    .unwrap()
            };
            let baseline_table = table_handle();
            let matches = || {
                let writer = NetworkWriter::acquire(&network).unwrap();
                writer
                    .decision_capture_matches(
                        &config,
                        &[],
                        &[],
                        &[],
                        vnet_dataplane::DecisionCaptureConfig {
                            group: audit.group,
                            generation: 1,
                        },
                        (
                            &writer.enforcement_fingerprint(&config).unwrap(),
                            writer
                                .existing_decision_capture_namespace_identity()
                                .unwrap()
                                .unwrap(),
                        ),
                    )
                    .unwrap()
            };
            assert!(!matches());
            {
                let collectors = service.decision_collectors.lock().unwrap();
                let entry = collectors.get(&network).unwrap();
                assert!(entry.pending);
                assert!(!entry.observers_installed);
            }
            // The first request has already acknowledged the policy. Its
            // listener fails independently while this group is occupied.
            let deadline = Instant::now() + Duration::from_secs(10);
            while !matches!(
                service.decision_collectors.lock().unwrap()[&network]
                    .collector
                    .as_ref()
                    .unwrap()
                    .status(),
                CollectorStatus::Failed(_)
            ) {
                assert!(
                    Instant::now() < deadline,
                    "listener did not report occupied group"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            blocker.stop();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !matches() {
                assert!(Instant::now() < deadline, "pending capture did not recover");
                service.retry_decision_collectors(service.decision_audit.as_ref().unwrap());
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(table_handle(), baseline_table);
            NetworkWriter::acquire(&network)
                .unwrap()
                .clear_decision_capture()
                .unwrap();
            assert!(!matches());
            assert_eq!(service.reconcile(&network).unwrap().revision, 1);
            assert!(matches());
            assert_eq!(table_handle(), baseline_table);
            service.shutdown_decision_collectors();
            assert!(!matches());
            assert_eq!(table_handle(), baseline_table);
        }

        #[test]
        #[ignore = "requires root, network namespaces and nftables"]
        fn helper_repairs_unwanted_endpoint_defaults_on_a_cached_revision() {
            for disabled in [false, true] {
                let network = format!("gw-{}-{}", u8::from(disabled), std::process::id());
                let mut config = network_config(&network);
                config.subnets.push(vnet_core::SubnetSpec {
                    name: "clients".into(),
                    cidr: "10.90.1.0/24".parse().unwrap(),
                });
                if disabled {
                    config.gateway = Some(vnet_core::GatewaySpec {
                        enabled: false,
                        node_identity: None,
                        nat: false,
                        uplink_interface: None,
                        egress: Vec::new(),
                        ingress: Vec::new(),
                    });
                }
                let store = Store::in_memory().unwrap();
                store.apply(&config).unwrap();
                let endpoint = store
                    .create_endpoint(&network, "clients", "client")
                    .unwrap();
                struct Cleanup<'a>(&'a str, &'a Endpoint);
                impl Drop for Cleanup<'_> {
                    fn drop(&mut self) {
                        let _ =
                            vnet_dataplane::remove_network(self.0, std::slice::from_ref(self.1));
                    }
                }
                let _cleanup = Cleanup(&network, &endpoint);
                let service = service_with_decision_audit(
                    store,
                    HelperDecisionAudit {
                        store: DecisionStore::open_in_memory(Default::default()).unwrap(),
                        group: 22,
                    },
                );
                let revision = service.reconcile(&network).unwrap().revision;
                let namespace = vnet_dataplane::endpoint_namespace(&endpoint);
                let ip = |args: &[&str]| {
                    let out = std::process::Command::new("ip")
                        .args(["-n", &namespace])
                        .args(args)
                        .output()
                        .unwrap();
                    assert!(
                        out.status.success(),
                        "{}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    out.stdout
                };
                for family in ["-4", "-6"] {
                    ip(&[family, "route", "replace", "default", "dev", "eth0"]);
                    assert!(!ip(&[family, "route", "show", "default"]).is_empty());
                    assert_eq!(service.reconcile(&network).unwrap().revision, revision);
                    assert!(ip(&[family, "route", "show", "default"]).is_empty());
                }
                service.shutdown_decision_collectors();
            }
        }

        #[test]
        fn helper_reconciliation_audit_uses_authenticated_uid_and_request_id() {
            let store = Store::in_memory().unwrap();
            store.apply(&network_config("blue")).unwrap();
            let service = Service {
                store: store.clone(),
                publication: PublicationLock::default(),
                identity_store: None,
                overlays: Vec::new(),
                decision_audit: None,
                decision_collectors: Default::default(),
                decision_audit_shutting_down: AtomicBool::new(false),
                retired_overlay_memberships: Default::default(),
                workload_slots: Default::default(),
                skip_dataplane_reconcile: true,
            };
            let result = service.reconcile_audited(1001, "request-helper-1", "blue");
            assert_eq!(result.unwrap().revision, 1);
            let events = store.audit_events(None, 10).unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].source, vnet_controller::AuditSource::Helper);
            assert_eq!(events[0].actor_uid, Some(1001));
            assert_eq!(events[0].request_id, "request-helper-1");
            assert_eq!(
                events[0].operation,
                Some(vnet_controller::LocalAuditOperation::NetworkReconcile)
            );
            assert_eq!(
                events[0].outcome,
                Some(vnet_controller::LocalAuditOutcome::Applied)
            );
            assert_eq!(events[0].revision, Some(1));
            assert!(
                service
                    .reconcile_audited(1001, "request-helper-2", "missing")
                    .is_err()
            );
            let events = store.audit_events(None, 10).unwrap();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].request_id, "request-helper-2");
            assert_eq!(
                events[0].outcome,
                Some(vnet_controller::LocalAuditOutcome::Failed)
            );
            assert_eq!(events[0].revision, None);
        }

        #[test]
        fn workload_admission_keeps_one_worker_for_reconciliation() {
            let service = Service {
                store: Store::in_memory().unwrap(),
                publication: PublicationLock::default(),
                identity_store: None,
                overlays: Vec::new(),
                decision_audit: None,
                decision_collectors: Default::default(),
                decision_audit_shutting_down: AtomicBool::new(false),
                retired_overlay_memberships: Default::default(),
                workload_slots: Default::default(),
                #[cfg(test)]
                skip_dataplane_reconcile: false,
            };
            let slots: Vec<_> = service
                .workload_slots
                .iter()
                .map(|s| s.lock().unwrap())
                .collect();
            let probe = || {
                let (mut client, mut server) = UnixStream::pair().unwrap();
                let peer = PeerIdentity::capture(&server, &[unsafe { libc::geteuid() }]).unwrap();
                let run = RunWorkload {
                    network: "/invalid".into(),
                    subnet: "subnet".into(),
                    endpoint: "worker".into(),
                    argv: vec!["true".into()],
                    env: Vec::new(),
                    cwd: "/".into(),
                    interactive: false,
                };
                service.run_workload(&mut server, &peer, run).unwrap();
                vnet_helper_protocol::read_workload_frame(&mut client).unwrap()
            };
            assert_eq!(
                probe(),
                WorkloadFrame::StartError(WorkloadError::LaunchFailed)
            );
            drop(slots);
            assert_eq!(
                probe(),
                WorkloadFrame::StartError(WorkloadError::InvalidRequest)
            );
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
        fn opens_identity_sidecars_without_following_symlinks() {
            use std::os::unix::fs::symlink;

            let dir = std::env::temp_dir().join(format!(
                "vnet-helper-identity-symlink-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            let target = dir.join("unrelated");
            let sidecar = dir.join("identity.db-wal");
            fs::write(&target, b"leave this file alone").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
            symlink(&target, &sidecar).unwrap();

            assert!(open_identity_sidecar(&sidecar).is_err());
            assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o644);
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
            let directory_guard =
                OperatorDatabaseDirectory::freeze(&database, OPERATOR_GID).unwrap();
            assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o2750);
            assert_eq!(
                canonical_database(&database, OPERATOR_GID, &[OPERATOR_UID]).unwrap(),
                database.canonicalize().unwrap()
            );
            directory_guard.restore().unwrap();
            assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o2770);
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o2750)).unwrap();
            {
                let _recovery_guard =
                    OperatorDatabaseDirectory::freeze(&database, OPERATOR_GID).unwrap();
                assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o2750);
            }
            assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o2770);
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
