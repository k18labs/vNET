use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
};
use vnet_controller::Store;
use vnet_core::{IngressRuleSpec, NetworkConfig, Protocol, validate_config};
use vnet_helper_protocol::{VmAttach, VmDetach, VmEndpointReceipt};
use vnet_identity::IdentityStore;

mod helper_client;

#[cfg(feature = "memguard")]
mod memguard_runtime;

#[derive(Parser)]
#[command(name = "vnet", version, about = "Manage self-hosted vNET networks")]
struct Cli {
    #[arg(long, env = "VNET_DB", default_value = "vnet.db")]
    db: PathBuf,
    /// Operator group GID shared by the helper, CLI, and daemon publication lock.
    #[arg(long, global = true, env = "VNET_PUBLICATION_LOCK_GID")]
    publication_lock_gid: Option<u32>,
    /// Unix socket used by the root-owned local reconciliation helper.
    #[arg(
        long,
        global = true,
        env = "VNET_HELPER_SOCKET",
        default_value = "/run/vnet-helper/helper.sock"
    )]
    helper_socket: PathBuf,
    #[arg(long, global = true, env = "VNET_IDENTITY_DB")]
    identity_db: Option<PathBuf>,
    /// Local policy decision audit database. Reading commands never create it.
    #[arg(
        long,
        global = true,
        env = "VNET_DECISION_AUDIT_DB",
        default_value = "vnet-decisions.db"
    )]
    decision_audit_db: PathBuf,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Create an empty, default-deny network.
    Create {
        name: String,
        #[arg(long)]
        cidr: ipnet::IpNet,
    },
    /// Manage subnets in an existing network.
    Subnet {
        #[command(subcommand)]
        command: SubnetCommand,
    },
    Validate {
        file: PathBuf,
    },
    Apply {
        file: PathBuf,
        /// Validate and summarize the desired configuration without saving or applying it.
        #[arg(long)]
        dry_run: bool,
        /// Apply only if the network still has this positive revision.
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        if_match: Option<i64>,
    },
    Doctor,
    Status {
        /// Include controller-side freshness and last reports for authorized remote agents.
        #[arg(long)]
        remote: bool,
    },
    /// Show a read-only snapshot of stored network and reconciliation counts.
    Stats {
        /// Include live nftables policy counters for locally managed networks.
        #[arg(long)]
        live: bool,
        /// Output format. Prometheus output requires `--live`.
        #[arg(long, value_enum, default_value = "text")]
        format: StatsFormat,
    },
    /// Read local policy decision audit events and collector health.
    DecisionAudit {
        #[command(subcommand)]
        command: DecisionAuditCommand,
    },
    /// List authorized route intent.
    Routes {
        #[command(subcommand)]
        command: RoutesCommand,
    },
    /// List active node memberships in configured networks.
    Nodes {
        #[command(subcommand)]
        command: NodesCommand,
    },
    /// List configured network policies.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Manage explicit bilateral network peering approvals.
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
    Run {
        #[arg(long)]
        network: String,
        #[arg(long)]
        subnet: String,
        #[arg(long)]
        name: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Network {
        #[command(subcommand)]
        command: NetworkCommand,
    },
    Endpoint {
        #[command(subcommand)]
        command: EndpointCommand,
    },
    /// Manage endpoints for local system-libvirt domains.
    Vm {
        #[command(subcommand)]
        command: VmCommand,
    },
    /// Publish explicitly configured TCP or UDP ports through a network gateway.
    Expose {
        #[command(subcommand)]
        command: ExposeCommand,
    },
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Back up controller and identity state for offline recovery.
    State {
        #[command(subcommand)]
        command: StateCommand,
    },
    /// Manage a network's WireGuard overlay.
    Overlay {
        #[command(subcommand)]
        command: OverlayCommand,
    },
}

#[derive(Subcommand)]
enum DecisionAuditCommand {
    /// Show newest-first local decision records as JSON.
    Events {
        /// Return records with an internal row ID older than this cursor.
        #[arg(long)]
        before_id: Option<i64>,
        /// Maximum records to return (1-1000).
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Show local collector and retained-event counters.
    Status,
}

#[derive(Subcommand)]
enum StateCommand {
    /// Create an online SQLite snapshot in a new directory.
    Backup {
        /// New directory where the snapshot and manifest will be written.
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Stats {
    networks: usize,
    endpoints: usize,
    applied: usize,
    pending: usize,
    failed: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum StatsFormat {
    #[default]
    Text,
    Prometheus,
}

fn collect_stats(store: &Store) -> Result<Stats> {
    use vnet_controller::DesiredState;

    let desired = store.desired_states()?;
    let mut stats = Stats::default();
    for state in desired {
        let (revision, is_present) = match &state {
            DesiredState::Present(present) => {
                stats.networks += 1;
                stats.endpoints += present.endpoints.len();
                (present.revision, true)
            }
            DesiredState::Removed(removed) => (removed.revision, false),
        };
        let status = store.reconciliation_status(state.name())?;
        match status {
            Some(status) if status.status == "error" => stats.failed += 1,
            Some(status)
                if is_present
                    && status.status == "applied"
                    && status.applied_revision == Some(revision) =>
            {
                stats.applied += 1;
            }
            _ => stats.pending += 1,
        }
    }
    Ok(stats)
}

fn prometheus_escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn format_prometheus_stats(
    stats: &Stats,
    counters: &[(String, vnet_dataplane::PolicyCounter)],
) -> String {
    let mut output = String::from(
        "# HELP vnet_networks Present desired networks.\n# TYPE vnet_networks gauge\n",
    );
    output.push_str(&format!("vnet_networks {}\n", stats.networks));
    output.push_str(
        "# HELP vnet_endpoints Present desired endpoints.\n# TYPE vnet_endpoints gauge\n",
    );
    output.push_str(&format!("vnet_endpoints {}\n", stats.endpoints));
    output.push_str("# HELP vnet_reconciliations Reconciliation states by status.\n# TYPE vnet_reconciliations gauge\n");
    output.push_str(&format!(
        "vnet_reconciliations{{status=\"applied\"}} {}\n",
        stats.applied
    ));
    output.push_str(&format!(
        "vnet_reconciliations{{status=\"pending\"}} {}\n",
        stats.pending
    ));
    output.push_str(&format!(
        "vnet_reconciliations{{status=\"failed\"}} {}\n",
        stats.failed
    ));
    output.push_str("# HELP vnet_policy_packets Packets matched by policy since the last firewall reconcile.\n# TYPE vnet_policy_packets counter\n");
    output.push_str("# HELP vnet_policy_bytes Bytes matched by policy since the last firewall reconcile.\n# TYPE vnet_policy_bytes counter\n");
    for (network, counter) in counters {
        let network = prometheus_escape_label(network);
        let policy = prometheus_escape_label(&counter.policy);
        output.push_str(&format!(
            "vnet_policy_packets{{network=\"{network}\",policy=\"{policy}\"}} {}\n",
            counter.packets
        ));
        output.push_str(&format!(
            "vnet_policy_bytes{{network=\"{network}\",policy=\"{policy}\"}} {}\n",
            counter.bytes
        ));
    }
    output
}

fn collect_policies(store: &Store, network: Option<&str>) -> Result<Vec<serde_json::Value>> {
    let mut policies = Vec::new();
    for state in store.desired_states()? {
        let vnet_controller::DesiredState::Present(present) = state else {
            continue;
        };
        if network.is_some_and(|selected| selected != present.name) {
            continue;
        }
        for policy in present.config.policies {
            policies.push(serde_json::json!({
                "network": present.name,
                "revision": present.revision,
                "state": "desired",
                "policy": policy,
            }));
        }
    }
    Ok(policies)
}

fn collect_routes(
    store: &Store,
    identities: Option<&IdentityStore>,
    network: Option<&str>,
) -> Result<Vec<serde_json::Value>> {
    let mut routes = Vec::new();
    for state in store.desired_states()? {
        let vnet_controller::DesiredState::Present(present) = state else {
            continue;
        };
        if network.is_some_and(|selected| selected != present.name) {
            continue;
        }
        for subnet in &present.config.subnets {
            routes.push(serde_json::json!({
                "network": present.name,
                "revision": present.revision,
                "state": "desired",
                "kind": "local_subnet",
                "destination": subnet.cidr,
                "subnet": subnet.name,
            }));
        }
        if let Some(identities) = identities {
            for peer in identities.authorized_peers(&present.name)? {
                for prefix in peer.allowed_prefixes {
                    routes.push(serde_json::json!({
                        "network": present.name,
                        "revision": present.revision,
                        "state": "desired",
                        "kind": "overlay_peer",
                        "destination": prefix,
                        "peer": peer.identity,
                        "underlay_endpoint": peer.endpoint,
                    }));
                }
            }
        }
    }
    Ok(routes)
}

fn collect_nodes(
    store: &Store,
    identities: &IdentityStore,
    network: Option<&str>,
) -> Result<Vec<serde_json::Value>> {
    let mut nodes = Vec::new();
    for state in store.desired_states()? {
        let vnet_controller::DesiredState::Present(present) = state else {
            continue;
        };
        if network.is_some_and(|selected| selected != present.name) {
            continue;
        }
        for peer in identities.authorized_peers(&present.name)? {
            nodes.push(serde_json::json!({
                "network": present.name,
                "identity": peer.identity,
                "state": "active",
                "public_key": peer.tunnel_public_key,
                "endpoint": peer.endpoint,
                "allowed_prefixes": peer.allowed_prefixes,
            }));
        }
    }
    Ok(nodes)
}

fn require_state_database(path: &Path) -> Result<()> {
    if !path.is_file() {
        anyhow::bail!(
            "state database `{}` is unavailable; apply a network first or pass its path with --db",
            path.display()
        );
    }
    Ok(())
}

fn open_decision_audit_if_present(
    path: &Path,
) -> Result<Option<vnet_decision_audit::DecisionStore>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error)
            .with_context(|| format!("inspect decision audit database `{}`", path.display())),
        Ok(metadata) => {
            anyhow::ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "decision audit database `{}` must be a regular non-symlink file",
                path.display()
            );
            vnet_decision_audit::DecisionStore::open(
                path,
                vnet_decision_audit::Retention::default(),
            )
            .map(Some)
            .with_context(|| format!("open decision audit database `{}`", path.display()))
        }
    }
}

fn identity_database(cli: &Cli) -> PathBuf {
    cli.identity_db
        .clone()
        .unwrap_or_else(|| cli.db.with_extension("identity.db"))
}

fn publication_lock(database: &Path, group_gid: Option<u32>) -> Result<vnet_api::PublicationLock> {
    if let Some(gid) = group_gid {
        #[cfg(unix)]
        {
            return vnet_api::PublicationLock::for_database_in_group(database, gid)
                .context("failed to resolve operator-group publication lock");
        }
        #[cfg(not(unix))]
        anyhow::bail!("operator-group publication locks are available on Unix only (GID {gid})");
    }
    vnet_api::PublicationLock::for_database(database)
        .context("failed to resolve controller publication lock")
}

#[derive(serde::Serialize)]
struct BackupManifest {
    version: u32,
    created_at_unix_seconds: u64,
    controller_identity: Option<String>,
    databases: std::collections::BTreeMap<String, String>,
}

fn backup_state(
    controller_database: &Path,
    identity_database: &Path,
    output: &Path,
    lock: &vnet_api::PublicationLock,
) -> Result<()> {
    require_existing_regular_file(controller_database, "controller")?;
    require_existing_regular_file(identity_database, "identity")?;
    let _guard = lock
        .acquire()
        .context("failed to acquire state publication lock for backup")?;
    let controller = Store::open_existing(controller_database).with_context(|| {
        format!(
            "failed to open controller database `{}`",
            controller_database.display()
        )
    })?;
    let identity = IdentityStore::open(identity_database).with_context(|| {
        format!(
            "failed to open identity database `{}`",
            identity_database.display()
        )
    })?;
    let controller_identity = controller.authority_controller()?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        anyhow::bail!(
            "backup parent `{}` does not exist or is not a directory",
            parent.display()
        );
    }
    if fs::symlink_metadata(output).is_ok() {
        anyhow::bail!("backup destination `{}` already exists", output.display());
    }
    fs::create_dir(output).with_context(|| {
        format!(
            "failed to create new backup directory `{}`",
            output.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(output, fs::Permissions::from_mode(0o700))?;
    }
    let write_result = (|| -> Result<()> {
        let mut checksums = std::collections::BTreeMap::new();
        for (name, source) in [
            ("controller.sqlite", controller_database),
            ("identity.sqlite", identity_database),
        ] {
            let destination = output.join(name);
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            drop(options.open(&destination)?);
            rusqlite::Connection::open(source)?
                .backup(
                    rusqlite::MAIN_DB,
                    &destination,
                    None::<fn(rusqlite::backup::Progress)>,
                )
                .with_context(|| format!("failed to create online backup for `{name}`"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&destination, fs::Permissions::from_mode(0o600))?;
            }
            let bytes = fs::read(&destination)?;
            checksums.insert(name.to_owned(), format!("sha256:{}", hex_sha256(&bytes)));
        }
        let created_at_unix_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let manifest = BackupManifest {
            version: 1,
            created_at_unix_seconds,
            controller_identity,
            databases: checksums,
        };
        let path = output.join("manifest.json");
        let mut manifest_options = fs::OpenOptions::new();
        manifest_options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            manifest_options.mode(0o600);
        }
        let mut file = manifest_options.open(&path)?;
        use std::io::Write;
        serde_json::to_writer_pretty(&mut file, &manifest)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        #[cfg(unix)]
        fs::File::open(output)?.sync_all()?;
        Ok(())
    })();
    drop(identity);
    drop(controller);
    if let Err(error) = write_result {
        let _ = fs::remove_dir_all(output);
        return Err(error);
    }
    Ok(())
}

fn require_existing_regular_file(path: &Path, label: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("{label} database `{}` is unavailable", path.display()))?;
    if !metadata.file_type().is_file() {
        anyhow::bail!(
            "{label} database `{}` must be a regular non-symlink file",
            path.display()
        );
    }
    Ok(())
}

fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Clone, Default)]
struct AuthorityPublisher {
    lock: vnet_api::PublicationLock,
    identity: Option<IdentityStore>,
}

impl AuthorityPublisher {
    fn for_store(
        database: &Path,
        identity_database: &Path,
        store: &Store,
        group_gid: Option<u32>,
    ) -> Result<Self> {
        let lock = publication_lock(database, group_gid)?;
        let identity = store
            .authority_controller()?
            .map(|_| IdentityStore::open(identity_database))
            .transpose()
            .with_context(|| {
                format!(
                    "failed to open identity database `{}`",
                    identity_database.display()
                )
            })?;
        Ok(Self { lock, identity })
    }

    fn with_identity(
        database: &Path,
        identity: IdentityStore,
        group_gid: Option<u32>,
    ) -> Result<Self> {
        Ok(Self {
            lock: publication_lock(database, group_gid)?,
            identity: Some(identity),
        })
    }

    fn mutate_network<T>(
        &self,
        store: &Store,
        network: &str,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _guard = self
            .lock
            .acquire_with_retry()
            .context("failed to acquire controller publication lock")?;
        let networks = Self::peered_networks(store, &[network.to_owned()])?;
        let mut generations = std::collections::BTreeMap::new();
        if let Some(identity) = &self.identity {
            for network in &networks {
                generations.insert(
                    network.clone(),
                    vnet_api::authority::mark_network_dirty(store, identity, network)?,
                );
            }
        }
        let result = operation();
        if let Some(identity) = &self.identity {
            for network in &networks {
                if let Some(network_generations) = generations.get(network) {
                    vnet_api::authority::publish_network(
                        store,
                        identity,
                        network,
                        network_generations,
                    )
                    .context("failed to publish CLI network mutation")?;
                }
            }
        }
        result
    }

    fn mutate_networks<T>(
        &self,
        store: &Store,
        networks: &[String],
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _guard = self
            .lock
            .acquire_with_retry()
            .context("failed to acquire controller publication lock")?;
        let networks = Self::peered_networks(store, networks)?;
        let mut generations = std::collections::BTreeMap::new();
        if let Some(identity) = &self.identity {
            for network in &networks {
                generations.insert(
                    network.clone(),
                    vnet_api::authority::mark_network_dirty(store, identity, network)?,
                );
            }
        }
        let result = operation();
        if let Some(identity) = &self.identity {
            for network in &networks {
                if let Some(network_generations) = generations.get(network) {
                    vnet_api::authority::publish_network(
                        store,
                        identity,
                        network,
                        network_generations,
                    )
                    .context("failed to publish CLI peering mutation")?;
                }
            }
        }
        result
    }

    fn publish_after_network_mutation<T>(
        &self,
        store: &Store,
        network: &str,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _guard = self
            .lock
            .acquire_with_retry()
            .context("failed to acquire controller publication lock")?;
        let networks = Self::peered_networks(store, &[network.to_owned()])?;
        let result = operation();
        if let Some(identity) = &self.identity {
            for network in &networks {
                let generations = store
                    .authority_assignments(Some(network))?
                    .into_iter()
                    .map(|assignment| (assignment.node, assignment.generation))
                    .collect();
                vnet_api::authority::publish_network(store, identity, network, &generations)
                    .context("failed to publish CLI network removal")?;
            }
        }
        result
    }

    fn mutate_identity<T>(
        &self,
        store: &Store,
        network_lookup: impl FnOnce() -> Result<Vec<String>>,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _guard = self
            .lock
            .acquire_with_retry()
            .context("failed to acquire controller publication lock")?;
        let networks = Self::peered_networks(store, &network_lookup()?)?;
        let mut generations = std::collections::BTreeMap::new();
        if let Some(identity) = &self.identity {
            for network in &networks {
                generations.insert(
                    network.clone(),
                    vnet_api::authority::mark_network_dirty(store, identity, network)?,
                );
            }
        }
        let result = operation();
        if let Some(identity) = &self.identity {
            for network in &networks {
                if let Some(network_generations) = generations.get(network) {
                    vnet_api::authority::publish_network(
                        store,
                        identity,
                        network,
                        network_generations,
                    )
                    .context("failed to publish CLI identity mutation")?;
                }
            }
        }
        result
    }

    fn peered_networks(store: &Store, networks: &[String]) -> Result<Vec<String>> {
        let mut expanded = std::collections::BTreeSet::new();
        for network in networks {
            expanded.insert(network.clone());
            match store.network_peerings(network) {
                Ok(peerings) => {
                    for peering in peerings.into_iter().filter(|p| p.active) {
                        expanded.insert(peering.peer);
                    }
                }
                Err(vnet_controller::StoreError::NotFound(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(expanded.into_iter().collect())
    }
}
#[derive(Subcommand)]
enum EndpointCommand {
    Create {
        network: String,
        subnet: String,
        name: String,
    },
    Delete {
        network: String,
        name: String,
    },
    List {
        #[arg(long)]
        network: Option<String>,
    },
    Namespace {
        network: String,
        name: String,
    },
}

#[derive(Subcommand)]
enum VmCommand {
    /// Prepare a vNET TAP and show the libvirt interface and guest network settings.
    Attach {
        #[arg(long, value_name = "UUID", value_parser = parse_vm_domain)]
        domain: String,
        #[arg(long, value_name = "NAME", value_parser = parse_vm_selector)]
        network: String,
        #[arg(long, value_name = "NAME", value_parser = parse_vm_selector)]
        subnet: String,
        #[arg(long, value_name = "NAME", value_parser = parse_vm_selector)]
        name: String,
        #[arg(long, value_name = "ADDRESS", value_parser = parse_vm_mac)]
        mac: String,
        /// Request a specific guest IP address.
        #[arg(long, value_name = "IP")]
        address: Option<IpAddr>,
        #[arg(long, value_enum, default_value = "text")]
        format: VmAttachFormat,
    },
    /// Remove a vNET endpoint after removing its interface from the inactive domain.
    Detach {
        #[arg(long, value_name = "UUID", value_parser = parse_vm_domain)]
        domain: String,
        #[arg(long, value_name = "NAME", value_parser = parse_vm_selector)]
        network: String,
        #[arg(long, value_name = "NAME", value_parser = parse_vm_selector)]
        name: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum VmAttachFormat {
    Text,
    Json,
}

fn parse_vm_domain(value: &str) -> Result<String, &'static str> {
    vnet_helper_protocol::valid_domain_uuid(value)
        .then(|| value.to_owned())
        .ok_or("expected a domain UUID in 8-4-4-4-12 hexadecimal format")
}

fn parse_vm_mac(value: &str) -> Result<String, &'static str> {
    vnet_helper_protocol::valid_mac(value)
        .then(|| value.to_owned())
        .ok_or("expected a MAC address with six colon-separated hexadecimal octets")
}

fn parse_vm_selector(value: &str) -> Result<String, vnet_core::ValidationError> {
    vnet_core::validate_name(value)?;
    Ok(value.to_owned())
}

fn escape_xml_attribute(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '\'' => escaped.push_str("&apos;"),
            '"' => escaped.push_str("&quot;"),
            '\t' => escaped.push_str("&#9;"),
            '\n' => escaped.push_str("&#10;"),
            '\r' => escaped.push_str("&#13;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn print_vm_attachment(
    request: &VmAttach,
    receipt: &VmEndpointReceipt,
    format: VmAttachFormat,
) -> Result<()> {
    let xml = format!(
        "<interface type='ethernet'>\n  <mac address='{}'/>\n  <target dev='{}' managed='no'/>\n</interface>",
        escape_xml_attribute(&request.mac),
        escape_xml_attribute(&receipt.tap_name),
    );
    match format {
        VmAttachFormat::Text => {
            println!(
                "Attached VM endpoint {} to {}/{}",
                request.endpoint, request.network, request.subnet
            );
            println!("MAC: {}", request.mac);
            println!("TAP: {}", receipt.tap_name);
            println!("\nGuest static network settings");
            println!("Address: {}/{}", receipt.address, receipt.prefix_length);
            println!("Gateway: {}", receipt.gateway);
            if let Some(address) = receipt.dns_address {
                println!("DNS address: {address}");
            }
            if let Some(domain) = &receipt.dns_domain {
                println!("DNS domain: {domain}");
            }
            println!("\nLibvirt interface XML\n{xml}");
        }
        VmAttachFormat::Json => {
            let output = serde_json::json!({
                "domain_uuid": request.domain_uuid,
                "network": request.network,
                "subnet": request.subnet,
                "endpoint": request.endpoint,
                "mac": request.mac,
                "tap_name": receipt.tap_name,
                "address": receipt.address,
                "prefix_length": receipt.prefix_length,
                "gateway": receipt.gateway,
                "dns_address": receipt.dns_address,
                "dns_domain": receipt.dns_domain,
                "libvirt_xml": xml,
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
    }
    Ok(())
}

#[derive(Subcommand)]
enum ExposeCommand {
    Add {
        network: String,
        endpoint: String,
        #[arg(long)]
        external_address: IpAddr,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        target_port: u16,
        #[arg(long, value_parser = parse_exposure_protocol)]
        protocol: Protocol,
    },
    Remove {
        network: String,
        #[arg(long)]
        external_address: IpAddr,
        #[arg(long)]
        port: u16,
        #[arg(long, value_parser = parse_exposure_protocol)]
        protocol: Protocol,
    },
    List {
        network: String,
    },
}

fn parse_exposure_protocol(value: &str) -> Result<Protocol, String> {
    match value {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        _ => Err("protocol must be tcp or udp".into()),
    }
}
#[derive(Subcommand)]
enum NetworkCommand {
    Delete { name: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SubnetTarget {
    network: String,
    subnet: String,
}

fn parse_subnet_target(value: &str) -> Result<SubnetTarget, String> {
    let (network, subnet) = value
        .split_once('/')
        .ok_or_else(|| "subnet target must be NETWORK/SUBNET".to_owned())?;
    vnet_core::validate_name(network).map_err(|error| error.to_string())?;
    vnet_core::validate_name(subnet).map_err(|error| error.to_string())?;
    Ok(SubnetTarget {
        network: network.to_owned(),
        subnet: subnet.to_owned(),
    })
}

#[derive(Subcommand)]
enum SubnetCommand {
    Create {
        #[arg(value_parser = parse_subnet_target, value_name = "NETWORK/SUBNET")]
        target: SubnetTarget,
        #[arg(long)]
        cidr: ipnet::IpNet,
    },
}

#[derive(Subcommand)]
enum RoutesCommand {
    List {
        #[arg(long)]
        network: Option<String>,
    },
}

#[derive(Subcommand)]
enum NodesCommand {
    List {
        #[arg(long)]
        network: Option<String>,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    List {
        #[arg(long)]
        network: Option<String>,
    },
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Approve peering from one side; the other network must also approve.
    Approve {
        network: String,
        peer: String,
    },
    List {
        network: String,
    },
    /// Revoke the relationship from either side.
    Revoke {
        network: String,
        peer: String,
    },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Manage node underlay metadata used by WireGuard peer configuration.
    Endpoint {
        #[arg(long)]
        network: Option<String>,
        identity: String,
        address: std::net::SocketAddr,
    },
}

#[derive(Subcommand)]
enum OverlayCommand {
    /// Apply current identity authorization to the network's router namespace.
    Reconcile(OverlayReconcileArgs),
}

#[derive(clap::Args)]
struct OverlayReconcileArgs {
    #[arg(long, value_name = "NAME")]
    network: String,
}

#[cfg(target_os = "linux")]
fn reconcile_overlay(db: &Path, helper_socket: &Path, args: OverlayReconcileArgs) -> Result<()> {
    require_state_database(db)?;
    let store = Store::open(db)?;
    let state = store
        .desired_state(&args.network)?
        .context("network has no desired state")?;
    let revision = state.revision();
    helper_client::HelperClient::new(helper_socket.to_path_buf())
        .reconcile_overlay(&args.network, revision)
        .map_err(anyhow::Error::msg)?;
    println!("reconciled WireGuard overlay for {}", args.network);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn reconcile_overlay(_db: &Path, _helper_socket: &Path, _args: OverlayReconcileArgs) -> Result<()> {
    require_linux()
}

fn require_linux() -> Result<()> {
    if !cfg!(target_os = "linux") {
        anyhow::bail!("vNET local networking commands require Linux; use WSL2 or a Linux host");
    }
    Ok(())
}

#[cfg(test)]
fn reconcile(store: &Store, network: &str) -> Result<()> {
    let writer = vnet_dataplane::NetworkWriter::acquire(network)?;
    reconcile_held(store, network, &writer)
}

fn reconcile_local_with_helper(
    store: &Store,
    publisher: &AuthorityPublisher,
    socket: &Path,
    network: &str,
    expected_revision: i64,
    expected_status: vnet_helper_protocol::ReconcileStatus,
) -> Result<()> {
    let before = store.desired_state(network)?.ok_or_else(|| {
        anyhow::anyhow!("network `{network}` disappeared before helper reconciliation")
    })?;
    anyhow::ensure!(
        before.revision() == expected_revision,
        "network `{network}` changed to revision {} before helper reconciliation (expected {expected_revision})",
        before.revision()
    );
    match (&expected_status, &before) {
        (
            vnet_helper_protocol::ReconcileStatus::Applied,
            vnet_controller::DesiredState::Present(_),
        )
        | (
            vnet_helper_protocol::ReconcileStatus::Removed,
            vnet_controller::DesiredState::Removed(_),
        ) => {}
        _ => {
            anyhow::bail!("network `{network}` desired-state kind does not match helper operation")
        }
    }

    match helper_client::HelperClient::new(socket.to_path_buf()).reconcile(
        network,
        expected_revision,
        expected_status.clone(),
    ) {
        Ok(_) => {}
        Err(error) if root_fallback_allowed(&error, effective_uid()) => {
            audit_local_action(
                store,
                vnet_controller::LocalAuditOperation::NetworkReconcile,
                network,
                vnet_controller::LocalAuditOutcome::Applied,
                vnet_controller::LocalAuditOutcome::Failed,
                || {
                    reconcile_local_direct(
                        store,
                        publisher,
                        network,
                        expected_revision,
                        &expected_status,
                    )
                },
                |_| Some(expected_revision),
            )?;
        }
        Err(error) => return Err(error.into()),
    }

    match expected_status {
        vnet_helper_protocol::ReconcileStatus::Applied => {
            let after = store.desired_state(network)?.ok_or_else(|| {
                anyhow::anyhow!("network `{network}` disappeared after helper acknowledgment")
            })?;
            anyhow::ensure!(
                matches!(&after, vnet_controller::DesiredState::Present(_))
                    && after.revision() == expected_revision,
                "network `{network}` changed after helper acknowledgment"
            );
        }
        vnet_helper_protocol::ReconcileStatus::Removed => {
            anyhow::ensure!(
                store.desired_state(network)?.is_none(),
                "network `{network}` removal was not acknowledged by the helper"
            );
        }
    }
    let status = store.reconciliation_status(network)?.ok_or_else(|| {
        anyhow::anyhow!("local reconciliation did not record status for `{network}`")
    })?;
    anyhow::ensure!(
        status.desired_revision == expected_revision
            && status.observed_revision == expected_revision
            && status.applied_revision == Some(expected_revision)
            && status.status
                == match expected_status {
                    vnet_helper_protocol::ReconcileStatus::Applied => "applied",
                    vnet_helper_protocol::ReconcileStatus::Removed => "removed",
                },
        "local reconciliation status for `{network}` does not match revision {expected_revision}"
    );
    Ok(())
}

fn present_network_revision(store: &Store, network: &str) -> Result<i64> {
    match store.desired_state(network)? {
        Some(vnet_controller::DesiredState::Present(state)) => Ok(state.revision),
        _ => anyhow::bail!("network `{network}` is no longer present"),
    }
}

#[cfg(target_os = "linux")]
fn write_endpoint_benchmark_timing(
    path: &Path,
    elapsed: std::time::Duration,
) -> std::io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};

    let mut timing = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    writeln!(timing, "{}", elapsed.as_nanos())
}

fn root_fallback_allowed(error: &helper_client::HelperClientError, effective_uid: u32) -> bool {
    effective_uid == 0 && matches!(error, helper_client::HelperClientError::Unavailable)
}

#[cfg(target_os = "linux")]
fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(not(target_os = "linux"))]
fn effective_uid() -> u32 {
    u32::MAX
}

fn require_direct_endpoints<'a>(
    mut endpoints: impl Iterator<Item = &'a vnet_core::Endpoint>,
) -> Result<()> {
    anyhow::ensure!(
        !endpoints.any(|e| e.attachment == vnet_core::EndpointAttachment::VmTap),
        "VM endpoint reconciliation requires the local helper"
    );
    Ok(())
}

fn reconcile_local_direct(
    store: &Store,
    publisher: &AuthorityPublisher,
    network: &str,
    expected_revision: i64,
    expected_status: &vnet_helper_protocol::ReconcileStatus,
) -> Result<()> {
    // Preserve the global lock order used by helper and writer clients.
    let writer = vnet_dataplane::NetworkWriter::acquire(network)?;
    let _publication = publisher.lock.acquire_with_retry()?;
    let state = store.desired_state(network)?.ok_or_else(|| {
        anyhow::anyhow!("network `{network}` disappeared before direct reconcile")
    })?;
    anyhow::ensure!(
        state.revision() == expected_revision,
        "network `{network}` changed to revision {} before direct reconcile (expected {expected_revision})",
        state.revision()
    );
    match (expected_status, state) {
        (
            vnet_helper_protocol::ReconcileStatus::Applied,
            vnet_controller::DesiredState::Present(present),
        ) => {
            anyhow::ensure!(
                present.config.network.name == network
                    && present
                        .endpoints
                        .iter()
                        .all(|endpoint| endpoint.network == network)
                    && present
                        .removed_endpoints
                        .iter()
                        .all(|endpoint| endpoint.network == network),
                "stored desired state for `{network}` has inconsistent network names"
            );
            require_direct_endpoints(present.endpoints.iter().chain(&present.removed_endpoints))?;
            validate_config(&present.config)?;
            writer.reconcile_with_removals(
                &present.config,
                &present.endpoints,
                &present.removed_endpoints,
            )?;
            store.record_reconciliation(
                network,
                expected_revision,
                expected_revision,
                Some(expected_revision),
                "applied",
                None,
            )?;
            store.acknowledge_present(network, expected_revision)?;
        }
        (
            vnet_helper_protocol::ReconcileStatus::Removed,
            vnet_controller::DesiredState::Removed(removed),
        ) => {
            anyhow::ensure!(
                removed
                    .endpoints
                    .iter()
                    .all(|endpoint| endpoint.network == network),
                "stored removal state for `{network}` has inconsistent endpoint names"
            );
            require_direct_endpoints(removed.endpoints.iter())?;
            writer.remove_network(&removed.endpoints)?;
            store.record_reconciliation(
                network,
                expected_revision,
                expected_revision,
                Some(expected_revision),
                "removed",
                None,
            )?;
            store.acknowledge_removed(network, expected_revision)?;
        }
        _ => anyhow::bail!("network `{network}` desired-state kind does not match operation"),
    }
    Ok(())
}

fn stored_network(store: &Store, network: &str) -> Result<(i64, NetworkConfig)> {
    store
        .get_network(network)
        .with_context(|| format!("load network `{network}`"))
}

fn create_network(
    store: &Store,
    publisher: &AuthorityPublisher,
    name: &str,
    cidr: ipnet::IpNet,
) -> Result<vnet_core::ApplyResult> {
    let config = NetworkConfig {
        network: vnet_core::NetworkSpec {
            name: name.to_owned(),
            cidr,
            default_policy: "deny".into(),
            encryption: "wireguard".into(),
        },
        subnets: vec![],
        policies: vec![],
        peering_policies: vec![],
        dns: None,
        gateway: None,
    };
    publisher.mutate_network(store, name, || {
        audit_local_mutation(
            store,
            vnet_controller::LocalAuditOperation::NetworkApply,
            name,
            // A missing precondition permits creation only. The transaction
            // rejects an existing network, including concurrent creation.
            || Ok(store.apply_if_revision(&config, None)?),
            |result| Some(result.revision),
        )
    })
}

fn persist_network_apply(
    store: &Store,
    publisher: &AuthorityPublisher,
    config: &NetworkConfig,
    if_match: Option<i64>,
) -> Result<vnet_core::ApplyResult> {
    let network = &config.network.name;
    publisher.mutate_network(store, network, || {
        audit_local_mutation(
            store,
            vnet_controller::LocalAuditOperation::NetworkApply,
            network,
            || {
                Ok(match if_match {
                    Some(revision) => store.apply_if_revision(config, Some(revision))?,
                    None => store.apply(config)?,
                })
            },
            |result| Some(result.revision),
        )
    })
}

fn apply_network_with_helper(
    store: &Store,
    publisher: &AuthorityPublisher,
    socket: &Path,
    config: &NetworkConfig,
    if_match: Option<i64>,
) -> Result<vnet_core::ApplyResult> {
    let result = persist_network_apply(store, publisher, config, if_match)?;
    reconcile_applied_network(store, publisher, socket, &result)?;
    Ok(result)
}

fn check_apply_dry_run_revision(
    database: &Path,
    network: &str,
    if_match: Option<i64>,
) -> Result<()> {
    use rusqlite::OptionalExtension;
    let Some(expected) = if_match else {
        return Ok(());
    };
    require_existing_regular_file(database, "controller")?;
    // Do not use Store::open_existing: it initializes/migrates the schema.
    // SQLite may maintain WAL coordination sidecars, but this connection cannot
    // write desired state, revisions or audit records and never creates the DB.
    let conn = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let current = conn
        .query_row(
            "SELECT revision FROM networks WHERE name=?1",
            [network],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(0);
    if expected != current {
        return Err(vnet_controller::StoreError::RevisionMismatch {
            network: network.to_owned(),
            expected,
            current,
        }
        .into());
    }
    Ok(())
}

fn create_subnet(
    store: &Store,
    publisher: &AuthorityPublisher,
    target: &SubnetTarget,
    cidr: ipnet::IpNet,
) -> Result<vnet_core::ApplyResult> {
    publisher.mutate_network(store, &target.network, || {
        audit_local_mutation(
            store,
            vnet_controller::LocalAuditOperation::NetworkApply,
            &target.network,
            || {
                let (revision, config) = stored_network(store, &target.network)?;
                persist_subnet_create(store, config, revision, &target.subnet, cidr)
            },
            |result| Some(result.revision),
        )
    })
}

fn persist_subnet_create(
    store: &Store,
    mut config: NetworkConfig,
    revision: i64,
    name: &str,
    cidr: ipnet::IpNet,
) -> Result<vnet_core::ApplyResult> {
    config.subnets.push(vnet_core::SubnetSpec {
        name: name.to_owned(),
        cidr,
    });
    Ok(store.apply_if_revision(&config, Some(revision))?)
}

fn reconcile_applied_network(
    store: &Store,
    publisher: &AuthorityPublisher,
    socket: &Path,
    result: &vnet_core::ApplyResult,
) -> Result<()> {
    if publisher.identity.is_none() {
        reconcile_local_with_helper(
            store,
            publisher,
            socket,
            &result.network,
            result.revision,
            vnet_helper_protocol::ReconcileStatus::Applied,
        )?;
    }
    Ok(())
}

fn mutate_exposure(
    store: &Store,
    publisher: &AuthorityPublisher,
    network: &str,
    update: impl FnOnce(&mut NetworkConfig) -> Result<()>,
) -> Result<i64> {
    publisher.mutate_network(store, network, || {
        let (revision, config) = stored_network(store, network)?;
        persist_exposure_update(store, config, revision, update)
    })
}

fn persist_exposure_update(
    store: &Store,
    mut config: NetworkConfig,
    revision: i64,
    update: impl FnOnce(&mut NetworkConfig) -> Result<()>,
) -> Result<i64> {
    update(&mut config)?;
    validate_config(&config)?;
    Ok(store.apply_if_revision(&config, Some(revision))?.revision)
}

fn configured_gateway_owner<'a>(config: &'a NetworkConfig, network: &str) -> Result<&'a str> {
    let gateway = config
        .gateway
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("network `{network}` has no configured gateway"))?;
    if !gateway.enabled || gateway.uplink_interface.is_none() {
        anyhow::bail!("network `{network}` has no enabled gateway uplink");
    }
    gateway
        .node_identity
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("network `{network}` gateway has no node identity"))
}

fn remove_ingress_rule(
    config: &mut NetworkConfig,
    network: &str,
    external_address: IpAddr,
    port: u16,
    protocol: Protocol,
) -> Result<()> {
    let clear_gateway = {
        let gateway = config
            .gateway
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("network `{network}` has no configured gateway"))?;
        let before = gateway.ingress.len();
        gateway.ingress.retain(|rule| {
            !(rule.external_address == external_address
                && rule.external_port == port
                && rule.protocol == protocol)
        });
        if gateway.ingress.len() == before {
            anyhow::bail!("no matching exposure exists on {external_address}:{port}");
        }
        gateway.ingress.is_empty() && gateway.egress.is_empty()
    };
    if clear_gateway {
        config.gateway = None;
    }
    Ok(())
}

fn require_gateway_target_assignment(
    store: &Store,
    network: &str,
    endpoint: &str,
    owner: &str,
) -> Result<()> {
    let endpoint_record = store
        .endpoints(Some(network))?
        .into_iter()
        .find(|candidate| candidate.name == endpoint)
        .ok_or_else(|| {
            anyhow::anyhow!("endpoint `{endpoint}` was not found in network `{network}`")
        })?;
    if store.authority_controller()?.is_some()
        && !store
            .assigned_endpoints(owner, network)?
            .iter()
            .any(|candidate| candidate.id == endpoint_record.id)
    {
        anyhow::bail!(
            "endpoint `{endpoint}` must be assigned to gateway node `{owner}` before it can be exposed"
        );
    }
    Ok(())
}

fn direct_present_state(
    store: &Store,
    network: &str,
) -> Result<Box<vnet_controller::PresentState>> {
    let Some(vnet_controller::DesiredState::Present(desired)) = store.desired_state(network)?
    else {
        anyhow::bail!("network `{network}` is no longer present");
    };
    require_direct_endpoints(desired.endpoints.iter().chain(&desired.removed_endpoints))?;
    Ok(desired)
}

fn reconcile_held(
    store: &Store,
    network: &str,
    writer: &vnet_dataplane::NetworkWriter<'_>,
) -> Result<()> {
    let desired = direct_present_state(store, network)?;
    if let Err(error) = writer.reconcile_with_removals(
        &desired.config,
        &desired.endpoints,
        &desired.removed_endpoints,
    ) {
        let applied = store
            .reconciliation_status(network)?
            .and_then(|s| s.applied_revision);
        store.record_reconciliation(
            network,
            desired.revision,
            desired.revision,
            applied,
            "error",
            Some(&error.to_string()),
        )?;
        return Err(error.into());
    }
    store.record_reconciliation(
        network,
        desired.revision,
        desired.revision,
        Some(desired.revision),
        "applied",
        None,
    )?;
    store.acknowledge_present(network, desired.revision)?;
    Ok(())
}

#[cfg(test)]
fn create_endpoint(
    store: &Store,
    publisher: &AuthorityPublisher,
    network: &str,
    subnet: &str,
    name: &str,
) -> Result<vnet_core::Endpoint> {
    let writer = vnet_dataplane::NetworkWriter::acquire(network)?;
    create_endpoint_held(store, publisher, network, subnet, name, &writer)
}

fn create_endpoint_held(
    store: &Store,
    publisher: &AuthorityPublisher,
    network: &str,
    subnet: &str,
    name: &str,
    writer: &vnet_dataplane::NetworkWriter<'_>,
) -> Result<vnet_core::Endpoint> {
    let endpoint = publisher.mutate_network(store, network, || {
        let desired = direct_present_state(store, network)?;
        Ok(store.create_endpoint_if_revision(network, subnet, name, desired.revision)?)
    })?;
    if let Err(error) = reconcile_held(store, network, writer) {
        if let Err(rollback) = cleanup_incarnation(store, publisher, &endpoint, writer) {
            return Err(error.context(format!("endpoint rollback failed: {rollback:#}")));
        }
        return Err(error);
    }
    Ok(endpoint)
}

fn run_workload_direct(
    store: &Store,
    publisher: &AuthorityPublisher,
    network: &str,
    subnet: &str,
    name: &str,
    command: &[String],
) -> Result<i32> {
    let writer = vnet_dataplane::NetworkWriter::acquire(network)?;
    let endpoint = create_endpoint_held(store, publisher, network, subnet, name, &writer)?;
    // API desired-state updates can commit while the writer is held. A
    // generation cannot reappear after deletion.
    if !store
        .endpoints(Some(network))?
        .iter()
        .any(|current| current.id == endpoint.id)
    {
        cleanup_incarnation(store, publisher, &endpoint, &writer)?;
        anyhow::bail!("endpoint was removed before workload launch");
    }
    let result = writer.run(&endpoint, command);
    let writer = vnet_dataplane::NetworkWriter::acquire(network)?;
    cleanup_incarnation(store, publisher, &endpoint, &writer)?;
    Ok(result?)
}

fn cleanup_incarnation(
    store: &Store,
    publisher: &AuthorityPublisher,
    endpoint: &vnet_core::Endpoint,
    writer: &vnet_dataplane::NetworkWriter<'_>,
) -> Result<()> {
    if publisher.publish_after_network_mutation(store, &endpoint.network, || {
        Ok(store.request_removal_if_incarnation(endpoint)?)
    })? {
        reconcile_held(store, &endpoint.network, writer)?;
    }
    Ok(())
}

#[cfg(test)]
fn remove_endpoint_held(
    store: &Store,
    publisher: &AuthorityPublisher,
    network: &str,
    name: &str,
    writer: &vnet_dataplane::NetworkWriter<'_>,
) -> Result<()> {
    publisher.publish_after_network_mutation(store, network, || {
        Ok(store.request_endpoint_removal(network, name)?)
    })?;
    reconcile_held(store, network, writer)
}

#[cfg(test)]
fn remove_endpoint(
    store: &Store,
    publisher: &AuthorityPublisher,
    network: &str,
    name: &str,
) -> Result<()> {
    let writer = vnet_dataplane::NetworkWriter::acquire(network)?;
    remove_endpoint_held(store, publisher, network, name, &writer)
}

fn read_config(path: &PathBuf) -> Result<NetworkConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parse {}", path.display()))
}

fn audit_local_mutation<T>(
    store: &Store,
    operation: vnet_controller::LocalAuditOperation,
    target: &str,
    action: impl FnOnce() -> Result<T>,
    revision: impl FnOnce(&T) -> Option<i64>,
) -> Result<T> {
    audit_local_action(
        store,
        operation,
        target,
        vnet_controller::LocalAuditOutcome::Accepted,
        vnet_controller::LocalAuditOutcome::Rejected,
        action,
        revision,
    )
}

fn audit_local_identity_mutation<T>(
    store: &Store,
    identity: &str,
    network: Option<&str>,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let occurred_at = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_secs(),
    )?;
    let request_id = format!(
        "cli-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_nanos()
    );
    let event = vnet_controller::LocalAuditEvent {
        occurred_at,
        request_id,
        actor_uid: effective_uid(),
        operation: vnet_controller::LocalAuditOperation::IdentityEndpointSet,
        target: "identity/endpoint".into(),
    };
    let context = vnet_controller::IdentityAuditContext {
        operation: vnet_controller::IdentityAuditOperation::MembershipEndpointSet,
        network: network.map(str::to_owned),
        identity: Some(identity.to_owned()),
    };
    let event_id = store.record_local_identity_audit_start(&event, &context)?;
    let result = action();
    let completed_at = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_secs(),
    )?;
    let outcome = if result.is_ok() {
        vnet_controller::LocalAuditOutcome::Accepted
    } else {
        vnet_controller::LocalAuditOutcome::Rejected
    };
    let completion = store
        .complete_local_audit_event(event_id, completed_at, outcome, None)
        .map_err(anyhow::Error::from);
    match (result, completion) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(error)) => Err(error.context(
            "local identity mutation completed but its audit result could not be persisted",
        )),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(audit_error)) => Err(error.context(format!(
            "the rejected identity mutation's audit result could not be persisted: {audit_error:#}"
        ))),
    }
}

fn audit_local_action<T>(
    store: &Store,
    operation: vnet_controller::LocalAuditOperation,
    target: &str,
    success_outcome: vnet_controller::LocalAuditOutcome,
    failure_outcome: vnet_controller::LocalAuditOutcome,
    action: impl FnOnce() -> Result<T>,
    revision: impl FnOnce(&T) -> Option<i64>,
) -> Result<T> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = || -> Result<i64> {
        Ok(i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .context("system clock is before the Unix epoch")?
                .as_secs(),
        )?)
    };
    let occurred_at = now()?;
    let request_id = format!(
        "cli-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_nanos()
    );
    let event = vnet_controller::LocalAuditEvent {
        occurred_at,
        request_id,
        actor_uid: effective_uid(),
        operation,
        target: target.to_owned(),
    };
    let event_id = store.record_local_audit_start(&event)?;
    let result = action();
    let (outcome, applied_revision) = match &result {
        Ok(value) => (success_outcome, revision(value)),
        Err(_) => (failure_outcome, None),
    };
    let completion = store
        .complete_local_audit_event(event_id, now()?, outcome, applied_revision)
        .map_err(anyhow::Error::from);
    match (result, completion) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(error)) => {
            Err(error
                .context("local mutation completed but its audit result could not be persisted"))
        }
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(audit_error)) => Err(error.context(format!(
            "the rejected mutation's audit result could not be persisted: {audit_error:#}"
        ))),
    }
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    #[cfg(feature = "memguard")]
    memguard_runtime::initialize()?;
    let identity_db = identity_database(&cli);
    match cli.command {
        Command::Create { name, cidr } => {
            require_linux()?;
            let store = Store::open(&cli.db)?;
            let publisher = AuthorityPublisher::for_store(
                &cli.db,
                &identity_db,
                &store,
                cli.publication_lock_gid,
            )?;
            let result = create_network(&store, &publisher, &name, cidr)?;
            reconcile_applied_network(&store, &publisher, &cli.helper_socket, &result)?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Subnet {
            command: SubnetCommand::Create { target, cidr },
        } => {
            require_linux()?;
            let store = Store::open(&cli.db)?;
            let publisher = AuthorityPublisher::for_store(
                &cli.db,
                &identity_db,
                &store,
                cli.publication_lock_gid,
            )?;
            let result = create_subnet(&store, &publisher, &target, cidr)?;
            reconcile_applied_network(&store, &publisher, &cli.helper_socket, &result)?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Validate { file } => {
            let c = read_config(&file)?;
            validate_config(&c)?;
            println!("valid: {}", c.network.name);
        }
        Command::Apply {
            file,
            dry_run,
            if_match,
        } => {
            let c = read_config(&file)?;
            validate_config(&c)?;
            if dry_run {
                check_apply_dry_run_revision(&cli.db, &c.network.name, if_match)?;
                println!(
                    "{}",
                    serde_json::json!({
                        "dry_run": true,
                        "network": c.network.name,
                        "cidr": c.network.cidr,
                        "subnets": c.subnets.len(),
                        "policies": c.policies.len(),
                        "dns_enabled": c.dns.as_ref().is_some_and(|dns| dns.enabled),
                    })
                );
                return Ok(ExitCode::SUCCESS);
            }
            require_linux()?;
            let store = Store::open(&cli.db)?;
            let publisher = AuthorityPublisher::for_store(
                &cli.db,
                &identity_db,
                &store,
                cli.publication_lock_gid,
            )?;
            let result =
                apply_network_with_helper(&store, &publisher, &cli.helper_socket, &c, if_match)?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Doctor => {
            let diagnostics = vnet_dataplane::doctor();
            for diagnostic in &diagnostics {
                let state = if diagnostic.available {
                    "ok"
                } else {
                    "missing"
                };
                println!("[{state}] {}: {}", diagnostic.component, diagnostic.detail);
            }
            if !local_network_available(&diagnostics) {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Status { remote } => {
            let store = Store::open(&cli.db)?;
            for (name, revision, cfg) in store.networks()? {
                let observed = store.reconciliation_status(&name)?;
                match observed {
                    Some(status) => println!(
                        "{name}\tdesired={revision}\tobserved={}\tapplied={:?}\tstatus={}\tcidr={}",
                        status.observed_revision,
                        status.applied_revision,
                        status.status,
                        cfg.network.cidr
                    ),
                    None => println!(
                        "{name}\tdesired={revision}\tobserved=0\tapplied=none\tstatus=pending\tcidr={}",
                        cfg.network.cidr
                    ),
                }
            }
            if remote {
                anyhow::ensure!(
                    identity_db.is_file(),
                    "remote status requires the controller identity database; pass its path with --identity-db"
                );
                let identities = IdentityStore::open(&identity_db)?;
                let now = i64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .context("system clock is before the Unix epoch")?
                        .as_secs(),
                )?;
                println!("Remote agents:");
                for (network, _, _) in store.networks()? {
                    for peer in identities.authorized_peers(&network)? {
                        let Some(status) = store.node_authority_status(&peer.identity, &network)?
                        else {
                            println!(
                                "{network}/{}\tdesired=none\tpending=false\tfreshness=not_assigned\tstatus=none",
                                peer.identity
                            );
                            continue;
                        };
                        let (freshness, report) = match status.last_report {
                            Some((report, expires_at)) => (
                                if (report.received_at..expires_at).contains(&now) {
                                    "recent"
                                } else {
                                    "stale"
                                },
                                Some(report),
                            ),
                            None => ("never_reported", None),
                        };
                        match report {
                            Some(report) => println!(
                                "{network}/{}\tdesired={:?}\tpending={}\tfreshness={freshness}\tstatus={}\tapplied={:?}\tobserved={}",
                                peer.identity,
                                status.desired_revision,
                                status.publication_pending,
                                report.status,
                                report.applied_revision,
                                report.observed_revision
                            ),
                            None => println!(
                                "{network}/{}\tdesired={:?}\tpending={}\tfreshness={freshness}\tstatus=none",
                                peer.identity, status.desired_revision, status.publication_pending
                            ),
                        }
                    }
                }
            }
        }
        Command::Stats { live, format } => {
            require_state_database(&cli.db)?;
            let store = Store::open(&cli.db)
                .with_context(|| format!("open state database `{}`", cli.db.display()))?;
            let stats = collect_stats(&store)?;
            anyhow::ensure!(
                format != StatsFormat::Prometheus || live,
                "Prometheus stats output requires `--live`"
            );
            let counters = if live {
                require_linux()?;
                use vnet_controller::DesiredState;
                let mut counters = Vec::new();
                for state in store.desired_states()? {
                    let DesiredState::Present(present) = state else {
                        continue;
                    };
                    let writer = vnet_dataplane::NetworkWriter::acquire(&present.name)
                        .with_context(|| format!("open local dataplane for `{}`", present.name))?;
                    for counter in writer.policy_counters()? {
                        counters.push((present.name.clone(), counter));
                    }
                }
                counters
            } else {
                Vec::new()
            };
            match format {
                StatsFormat::Prometheus => print!("{}", format_prometheus_stats(&stats, &counters)),
                StatsFormat::Text => {
                    println!("Networks: {}", stats.networks);
                    println!("Endpoints: {}", stats.endpoints);
                    println!("Reconciliation:");
                    println!("  applied: {}", stats.applied);
                    println!("  pending: {}", stats.pending);
                    println!("  failed:  {}", stats.failed);
                    if live {
                        println!("Live policy counters (since last reconcile):");
                        for (network, counter) in counters {
                            println!(
                                "  {network}/{}: packets={} bytes={}",
                                counter.policy, counter.packets, counter.bytes
                            );
                        }
                    }
                }
            }
        }
        Command::DecisionAudit { command } => {
            let store = open_decision_audit_if_present(&cli.decision_audit_db)?;
            match command {
                DecisionAuditCommand::Events { before_id, limit } => {
                    if let Some(before_id) = before_id {
                        anyhow::ensure!(before_id > 0, "--before-id must be positive");
                    }
                    anyhow::ensure!(
                        (1..=vnet_decision_audit::MAX_PAGE_SIZE).contains(&limit),
                        "--limit must be between 1 and {}",
                        vnet_decision_audit::MAX_PAGE_SIZE
                    );
                    let (enabled, events) = match store {
                        Some(store) => (true, store.page(before_id, limit)?),
                        None => (false, Vec::new()),
                    };
                    let next_before_id = events.last().map(|event| event.id);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "enabled": enabled,
                            "events": events,
                            "next_before_id": next_before_id,
                        }))?
                    );
                }
                DecisionAuditCommand::Status => {
                    let (enabled, health) = match store {
                        Some(store) => (true, store.health()?),
                        None => (false, vnet_decision_audit::CollectorHealth::default()),
                    };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "enabled": enabled,
                            "collector": health,
                        }))?
                    );
                }
            }
        }
        Command::Routes {
            command: RoutesCommand::List { network },
        } => {
            require_state_database(&cli.db)?;
            let store = Store::open(&cli.db)
                .with_context(|| format!("open state database `{}`", cli.db.display()))?;
            let identity_path = identity_db.clone();
            if !identity_path.is_file() {
                eprintln!(
                    "note: identity database `{}` is unavailable; overlay route entries are omitted",
                    identity_path.display()
                );
            }
            let identities = identity_path
                .is_file()
                .then(|| IdentityStore::open(&identity_path))
                .transpose()
                .with_context(|| format!("open identity database `{}`", identity_path.display()))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&collect_routes(
                    &store,
                    identities.as_ref(),
                    network.as_deref(),
                )?)?
            );
        }
        Command::Nodes {
            command: NodesCommand::List { network },
        } => {
            require_state_database(&cli.db)?;
            let store = Store::open(&cli.db)
                .with_context(|| format!("open state database `{}`", cli.db.display()))?;
            if !identity_db.is_file() {
                eprintln!(
                    "note: identity database `{}` is unavailable; no enrolled nodes are listed",
                    identity_db.display()
                );
                println!("[]");
            } else {
                let identities = IdentityStore::open(&identity_db).with_context(|| {
                    format!("open identity database `{}`", identity_db.display())
                })?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&collect_nodes(
                        &store,
                        &identities,
                        network.as_deref(),
                    )?)?
                );
            }
        }
        Command::Policy {
            command: PolicyCommand::List { network },
        } => {
            require_state_database(&cli.db)?;
            let store = Store::open(&cli.db)
                .with_context(|| format!("open state database `{}`", cli.db.display()))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&collect_policies(&store, network.as_deref(),)?)?
            );
        }
        Command::Peer { command } => {
            require_state_database(&cli.db)?;
            let store = Store::open(&cli.db)
                .with_context(|| format!("open state database `{}`", cli.db.display()))?;
            match command {
                PeerCommand::Approve { network, peer } => {
                    let publisher = AuthorityPublisher::for_store(
                        &cli.db,
                        &identity_db,
                        &store,
                        cli.publication_lock_gid,
                    )?;
                    let result = publisher.mutate_networks(
                        &store,
                        &[network.clone(), peer.clone()],
                        || Ok(store.approve_network_peering(&network, &peer)?),
                    )?;
                    println!("{}", serde_json::to_string_pretty(&result)?);
                }
                PeerCommand::List { network } => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&store.network_peerings(&network)?)?
                    );
                }
                PeerCommand::Revoke { network, peer } => {
                    let publisher = AuthorityPublisher::for_store(
                        &cli.db,
                        &identity_db,
                        &store,
                        cli.publication_lock_gid,
                    )?;
                    publisher.mutate_networks(&store, &[network.clone(), peer.clone()], || {
                        Ok(store.revoke_network_peering(&network, &peer)?)
                    })?;
                    println!("revoked peering {network} <-> {peer}");
                }
            }
        }
        Command::Run {
            network,
            subnet,
            name,
            command,
        } => {
            require_linux()?;
            let store = Store::open(&cli.db)?;
            let publisher = AuthorityPublisher::for_store(
                &cli.db,
                &identity_db,
                &store,
                cli.publication_lock_gid,
            )?;
            if use_local_run_helper(publisher.identity.is_some()) {
                use std::io::IsTerminal;
                let workload = vnet_helper_protocol::RunWorkload {
                    network: network.clone(),
                    subnet: subnet.clone(),
                    endpoint: name.clone(),
                    argv: command.clone(),
                    env: run_environment()?,
                    cwd: std::env::current_dir()?
                        .into_os_string()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("current directory is not valid UTF-8"))?,
                    interactive: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
                };
                match helper_client::HelperClient::new(cli.helper_socket.clone()).run(workload) {
                    Ok(status) => return Ok(ExitCode::from(status)),
                    Err(error) if root_fallback_allowed(&error, effective_uid()) => {
                        let status = run_workload_direct(
                            &store, &publisher, &network, &subnet, &name, &command,
                        )?;
                        return Ok(ExitCode::from(status as u8));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            let status =
                run_workload_direct(&store, &publisher, &network, &subnet, &name, &command)?;
            return Ok(ExitCode::from(status as u8));
        }
        Command::Network {
            command: NetworkCommand::Delete { name },
        } => {
            require_linux()?;
            let store = Store::open(&cli.db)?;
            let publisher = AuthorityPublisher::for_store(
                &cli.db,
                &identity_db,
                &store,
                cli.publication_lock_gid,
            )?;
            let remote_authority = publisher.identity.is_some();
            let removal = publisher.publish_after_network_mutation(&store, &name, || {
                audit_local_mutation(
                    &store,
                    vnet_controller::LocalAuditOperation::NetworkDelete,
                    &name,
                    || Ok(store.request_network_removal(&name)?),
                    |removed| Some(removed.revision),
                )
            })?;
            if remote_authority {
                println!("published removal for network {name}");
            } else {
                reconcile_local_with_helper(
                    &store,
                    &publisher,
                    &cli.helper_socket,
                    &name,
                    removal.revision,
                    vnet_helper_protocol::ReconcileStatus::Removed,
                )?;
                println!("removed network {name}");
            }
        }
        Command::Endpoint { command } => {
            let store = Store::open(&cli.db)?;
            match command {
                EndpointCommand::Create {
                    network,
                    subnet,
                    name,
                } => {
                    require_linux()?;
                    let publisher = AuthorityPublisher::for_store(
                        &cli.db,
                        &identity_db,
                        &store,
                        cli.publication_lock_gid,
                    )?;
                    let (endpoint, accepted_at) =
                        publisher.mutate_network(&store, &network, || {
                            audit_local_mutation(
                                &store,
                                vnet_controller::LocalAuditOperation::EndpointCreate,
                                &format!("{network}/{name}"),
                                || {
                                    Ok(store.create_endpoint_with_acceptance(
                                        &network, &subnet, &name,
                                    )?)
                                },
                                |(endpoint, _)| {
                                    store
                                        .desired_state(&endpoint.network)
                                        .ok()
                                        .flatten()
                                        .map(|state| state.revision())
                                },
                            )
                        })?;
                    if publisher.identity.is_none() {
                        let revision = present_network_revision(&store, &network)?;
                        if let Err(error) = reconcile_local_with_helper(
                            &store,
                            &publisher,
                            &cli.helper_socket,
                            &network,
                            revision,
                            vnet_helper_protocol::ReconcileStatus::Applied,
                        ) {
                            let cleanup =
                                publisher.publish_after_network_mutation(&store, &network, || {
                                    Ok(store.request_removal_if_incarnation(&endpoint)?)
                                });
                            match cleanup {
                                Ok(true) => {
                                    let cleanup_revision =
                                        present_network_revision(&store, &network)?;
                                    if let Err(cleanup_error) = reconcile_local_with_helper(
                                        &store,
                                        &publisher,
                                        &cli.helper_socket,
                                        &network,
                                        cleanup_revision,
                                        vnet_helper_protocol::ReconcileStatus::Applied,
                                    ) {
                                        return Err(error.context(format!(
                                            "endpoint cleanup reconciliation failed: {cleanup_error:#}"
                                        )));
                                    }
                                }
                                Ok(false) => {}
                                Err(cleanup_error) => {
                                    return Err(error.context(format!(
                                        "endpoint cleanup publication failed: {cleanup_error:#}"
                                    )));
                                }
                            }
                            return Err(error);
                        }
                        #[cfg(target_os = "linux")]
                        {
                            let elapsed = accepted_at.elapsed();
                            if let Some(path) = std::env::var_os("VNET_BENCH_ENDPOINT_TIMING_FILE")
                            {
                                // Benchmark output must not change the CLI's output or result.
                                let _ = write_endpoint_benchmark_timing(Path::new(&path), elapsed);
                            }
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = accepted_at;
                    println!("{}", serde_json::to_string_pretty(&endpoint)?);
                }
                EndpointCommand::Delete { network, name } => {
                    require_linux()?;
                    let publisher = AuthorityPublisher::for_store(
                        &cli.db,
                        &identity_db,
                        &store,
                        cli.publication_lock_gid,
                    )?;
                    publisher.publish_after_network_mutation(&store, &network, || {
                        audit_local_mutation(
                            &store,
                            vnet_controller::LocalAuditOperation::EndpointDelete,
                            &format!("{network}/{name}"),
                            || Ok(store.request_endpoint_removal(&network, &name)?),
                            |endpoint| {
                                store
                                    .desired_state(&endpoint.network)
                                    .ok()
                                    .flatten()
                                    .map(|state| state.revision())
                            },
                        )
                    })?;
                    if publisher.identity.is_none() {
                        reconcile_local_with_helper(
                            &store,
                            &publisher,
                            &cli.helper_socket,
                            &network,
                            present_network_revision(&store, &network)?,
                            vnet_helper_protocol::ReconcileStatus::Applied,
                        )?;
                    }
                    println!("removed {network}/{name}");
                }
                EndpointCommand::Namespace { network, name } => {
                    require_linux()?;
                    let endpoint = store
                        .endpoints(Some(&network))?
                        .into_iter()
                        .find(|e| e.name == name)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "endpoint `{name}` was not found in network `{network}`"
                            )
                        })?;
                    println!("{}", vnet_dataplane::endpoint_namespace(&endpoint));
                }
                EndpointCommand::List { network } => println!(
                    "{}",
                    serde_json::to_string_pretty(&store.endpoints(network.as_deref())?)?
                ),
            }
        }
        Command::Vm { command } => {
            let client = helper_client::HelperClient::new(cli.helper_socket);
            match command {
                VmCommand::Attach {
                    domain,
                    network,
                    subnet,
                    name,
                    mac,
                    address,
                    format,
                } => {
                    let request = VmAttach {
                        domain_uuid: domain,
                        network,
                        subnet,
                        endpoint: name,
                        mac,
                        requested_address: address,
                    };
                    let receipt = client
                        .vm_attach(request.clone())
                        .context("failed to attach VM endpoint")?;
                    print_vm_attachment(&request, &receipt, format)?;
                }
                VmCommand::Detach {
                    domain,
                    network,
                    name,
                } => {
                    client
                        .vm_detach(VmDetach {
                            domain_uuid: domain,
                            network: network.clone(),
                            endpoint: name.clone(),
                        })
                        .context("failed to detach VM endpoint")?;
                    println!("Detached VM endpoint {name} from {network}");
                }
            }
        }
        Command::Expose { command } => {
            let store = Store::open(&cli.db)?;
            match command {
                ExposeCommand::List { network } => {
                    let (_, config) = stored_network(&store, &network)?;
                    let ingress = config
                        .gateway
                        .map(|gateway| gateway.ingress)
                        .unwrap_or_default();
                    println!("{}", serde_json::to_string_pretty(&ingress)?);
                }
                ExposeCommand::Add {
                    network,
                    endpoint,
                    external_address,
                    port,
                    target_port,
                    protocol,
                } => {
                    let publisher = AuthorityPublisher::for_store(
                        &cli.db,
                        &identity_db,
                        &store,
                        cli.publication_lock_gid,
                    )?;
                    let remote_authority = store.authority_controller()?.is_some();
                    if !remote_authority {
                        require_linux()?;
                    }
                    let revision = mutate_exposure(&store, &publisher, &network, |config| {
                        let owner = configured_gateway_owner(config, &network)?.to_owned();
                        require_gateway_target_assignment(&store, &network, &endpoint, &owner)?;
                        let gateway = config.gateway.as_mut().ok_or_else(|| {
                            anyhow::anyhow!("network `{network}` has no configured gateway")
                        })?;
                        gateway.ingress.push(IngressRuleSpec {
                            endpoint: endpoint.clone(),
                            external_address,
                            protocol,
                            external_port: port,
                            target_port,
                        });
                        Ok(())
                    })?;
                    if remote_authority {
                        println!(
                            "published {network}/{endpoint} {protocol:?} {external_address}:{port} -> {target_port}; gateway node will reconcile from its authority snapshot"
                        );
                    } else {
                        reconcile_local_with_helper(
                            &store,
                            &publisher,
                            &cli.helper_socket,
                            &network,
                            revision,
                            vnet_helper_protocol::ReconcileStatus::Applied,
                        )?;
                        println!(
                            "published {network}/{endpoint} {protocol:?} {external_address}:{port} -> {target_port}"
                        );
                    }
                }
                ExposeCommand::Remove {
                    network,
                    external_address,
                    port,
                    protocol,
                } => {
                    let publisher = AuthorityPublisher::for_store(
                        &cli.db,
                        &identity_db,
                        &store,
                        cli.publication_lock_gid,
                    )?;
                    let remote_authority = store.authority_controller()?.is_some();
                    if !remote_authority {
                        require_linux()?;
                    }
                    let revision = mutate_exposure(&store, &publisher, &network, |config| {
                        remove_ingress_rule(config, &network, external_address, port, protocol)
                    })?;
                    if remote_authority {
                        println!(
                            "removed exposure {network} {protocol:?} {external_address}:{port}; gateway node will reconcile from its authority snapshot"
                        );
                    } else {
                        reconcile_local_with_helper(
                            &store,
                            &publisher,
                            &cli.helper_socket,
                            &network,
                            revision,
                            vnet_helper_protocol::ReconcileStatus::Applied,
                        )?;
                        println!(
                            "removed exposure {network} {protocol:?} {external_address}:{port}"
                        );
                    }
                }
            }
        }
        Command::Overlay {
            command: OverlayCommand::Reconcile(args),
        } => reconcile_overlay(&cli.db, &cli.helper_socket, args)?,
        Command::Identity { command } => match command {
            IdentityCommand::Endpoint {
                network,
                identity,
                address,
            } => {
                let identities = IdentityStore::open(&identity_db).with_context(|| {
                    format!("open identity database `{}`", identity_db.display())
                })?;
                let store = Store::open(&cli.db)?;
                let publisher = AuthorityPublisher::with_identity(
                    &cli.db,
                    identities.clone(),
                    cli.publication_lock_gid,
                )?;
                audit_local_identity_mutation(&store, &identity, network.as_deref(), || {
                    publisher.mutate_identity(
                        &store,
                        || match network.clone() {
                            Some(network) => Ok(vec![network]),
                            None => Ok(identities.membership_networks(&identity)?),
                        },
                        || {
                            Ok(identities.set_membership_endpoint(
                                network.as_deref(),
                                &identity,
                                address,
                            )?)
                        },
                    )
                })?;
                println!("updated WireGuard endpoint for {identity} to {address}");
            }
        },
        Command::State {
            command: StateCommand::Backup { output },
        } => {
            backup_state(
                &cli.db,
                &identity_db,
                &output,
                &publication_lock(&cli.db, cli.publication_lock_gid)?,
            )?;
            println!("state backup written to {}", output.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn local_network_available(checks: &[vnet_dataplane::Diagnostic]) -> bool {
    checks
        .iter()
        .all(|check| check.available || matches!(check.component, "wg" | "SO_PEERPIDFD"))
}

fn use_local_run_helper(remote_authority: bool) -> bool {
    !remote_authority
}

fn run_environment() -> Result<Vec<(String, String)>> {
    std::env::vars_os()
        .map(|(name, value)| {
            let name = name
                .into_string()
                .map_err(|_| anyhow::anyhow!("environment variable name is not valid UTF-8"))?;
            let value = value
                .into_string()
                .map_err(|_| anyhow::anyhow!("environment variable `{name}` is not valid UTF-8"))?;
            Ok((name, value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use std::str::FromStr;
    use vnet_core::{GatewaySpec, NetworkSpec, PolicyAction, PolicySpec, SubnetSpec};

    #[test]
    fn conditional_apply_cli_accepts_positive_revision_with_dry_run() {
        for args in [
            vec!["vnet", "apply", "network.toml", "--if-match", "3"],
            vec![
                "vnet",
                "apply",
                "--dry-run",
                "--if-match",
                "3",
                "network.toml",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }
        for revision in ["0", "-1", "invalid", "9223372036854775808"] {
            assert!(
                Cli::try_parse_from(["vnet", "apply", "network.toml", "--if-match", revision])
                    .is_err()
            );
        }
    }

    #[test]
    fn conditional_apply_dry_run_reads_live_wal_without_mutating_state() {
        let path = std::env::temp_dir().join(format!(
            "vnet-conditional-dry-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(check_apply_dry_run_revision(&path, "dry", None).is_ok());
        assert!(check_apply_dry_run_revision(&path, "dry", Some(1)).is_err());
        assert!(!path.exists());
        let store = Store::open(&path).unwrap();
        let config = config("dry");
        store.apply(&config).unwrap();
        store.apply(&config).unwrap();
        let before = serde_json::to_value(store.get_network("dry").unwrap().1).unwrap();
        assert!(check_apply_dry_run_revision(&path, "dry", Some(2)).is_ok());
        assert!(check_apply_dry_run_revision(&path, "dry", Some(1)).is_err());
        assert!(check_apply_dry_run_revision(&path, "absent", Some(2)).is_err());
        assert_eq!(store.get_network("dry").unwrap().0, 2);
        assert_eq!(
            serde_json::to_value(store.get_network("dry").unwrap().1).unwrap(),
            before
        );
        assert!(store.audit_events(None, 10).unwrap().is_empty());
        assert!(store.reconciliation_status("dry").unwrap().is_none());
        drop(store);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn conditional_apply_dry_run_does_not_migrate_legacy_schema() {
        let path = std::env::temp_dir().join(format!(
            "vnet-conditional-legacy-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE networks(name TEXT PRIMARY KEY, revision INTEGER NOT NULL); INSERT INTO networks VALUES('legacy',7);").unwrap();
        drop(conn);
        let before = fs::read(&path).unwrap();
        check_apply_dry_run_revision(&path, "legacy", Some(7)).unwrap();
        assert!(check_apply_dry_run_revision(&path, "legacy", Some(6)).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        let conn = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        drop(conn);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn conditional_apply_competing_transactions_only_commit_one_revision() {
        let path = std::env::temp_dir().join(format!(
            "vnet-conditional-race-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = Store::open(&path).unwrap();
        store.apply(&config("race")).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let mut workers = vec![];
        for (name, cidr) in [("left", "10.0.2.0/24"), ("right", "10.0.3.0/24")] {
            let store = Store::open(&path).unwrap();
            let barrier = barrier.clone();
            let mut config = config("race");
            config.subnets.push(SubnetSpec {
                name: name.into(),
                cidr: cidr.parse().unwrap(),
            });
            workers.push(std::thread::spawn(move || {
                // Separate connections and publication objects deliberately
                // exercise SQLite's transaction-level precondition check.
                barrier.wait();
                (
                    name,
                    persist_network_apply(&store, &AuthorityPublisher::default(), &config, Some(1))
                        .is_ok(),
                )
            }));
        }
        barrier.wait();
        let outcomes = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(outcomes.iter().filter(|(_, accepted)| *accepted).count(), 1);
        let (revision, saved) = store.get_network("race").unwrap();
        assert_eq!(revision, 2);
        assert_eq!(
            saved.subnets[1].name,
            outcomes.iter().find(|(_, accepted)| *accepted).unwrap().0
        );
        let audit = store.audit_events(None, 10).unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!(
            audit
                .iter()
                .filter(|event| event.outcome == Some(vnet_controller::LocalAuditOutcome::Rejected))
                .count(),
            1
        );
        // Omitting the option keeps ordinary unconditional update behavior.
        assert_eq!(
            persist_network_apply(
                &store,
                &AuthorityPublisher::default(),
                &config("race"),
                None
            )
            .unwrap()
            .revision,
            3
        );
        drop(store);
        fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conditional_apply_success_reconciles_and_stale_failure_is_audited_without_helper_call() {
        use std::os::unix::net::UnixListener;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        use vnet_helper_protocol::{
            Operation, Receipt, Request, Response, VERSION, read_frame, write_frame,
        };
        let socket = std::env::temp_dir().join(format!(
            "vnet-condition-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let store = Store::in_memory().unwrap();
        store.apply(&config("conditional")).unwrap();
        let peer_store = store.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let peer_stopped = stopped.clone();
        let peer_calls = calls.clone();
        let peer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !peer_stopped.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let request: Request =
                    serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                assert_eq!(
                    request.operation,
                    Operation::ReconcileNetwork {
                        network: "conditional".into()
                    }
                );
                peer_calls.fetch_add(1, Ordering::AcqRel);
                let revision = peer_store.get_network("conditional").unwrap().0;
                peer_store
                    .record_reconciliation(
                        "conditional",
                        revision,
                        revision,
                        Some(revision),
                        "applied",
                        None,
                    )
                    .unwrap();
                let response = Response {
                    version: VERSION,
                    request_id: request.request_id,
                    result: Ok(Receipt {
                        revision,
                        status: vnet_helper_protocol::ReconcileStatus::Applied,
                        vm_endpoint: None,
                    }),
                };
                write_frame(&mut stream, &serde_json::to_vec(&response).unwrap()).unwrap();
            }
        });
        let mut changed = config("conditional");
        changed.subnets.push(SubnetSpec {
            name: "extra".into(),
            cidr: "10.0.2.0/24".parse().unwrap(),
        });
        let publisher = AuthorityPublisher::default();
        let applied =
            apply_network_with_helper(&store, &publisher, &socket, &changed, Some(1)).unwrap();
        assert_eq!(applied.revision, 2);
        let rejected =
            apply_network_with_helper(&store, &publisher, &socket, &config("conditional"), Some(1));
        assert!(rejected.is_err());
        stopped.store(true, Ordering::Release);
        peer.join().unwrap();
        fs::remove_file(socket).unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 1);
        let (revision, saved) = store.get_network("conditional").unwrap();
        assert_eq!(revision, 2);
        assert_eq!(
            serde_json::to_value(saved).unwrap(),
            serde_json::to_value(changed).unwrap()
        );
        let audit = store.audit_events(None, 10).unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!(
            audit[0].outcome,
            Some(vnet_controller::LocalAuditOutcome::Rejected)
        );
        assert_eq!(audit[0].actor_uid, Some(effective_uid()));
        assert_eq!(
            audit[0].operation,
            Some(vnet_controller::LocalAuditOperation::NetworkApply)
        );
        assert_eq!(audit[1].revision, Some(2));
        assert_eq!(
            store
                .reconciliation_status("conditional")
                .unwrap()
                .unwrap()
                .applied_revision,
            Some(2)
        );
    }

    #[test]
    fn authoring_cli_accepts_ipv4_and_ipv6_network_and_subnet_creation() {
        for cidr in ["10.100.0.0/16", "fd00:100::/48"] {
            assert!(Cli::try_parse_from(["vnet", "create", "production", "--cidr", cidr]).is_ok());
        }
        for cidr in ["10.100.1.0/24", "fd00:100:0:1::/64"] {
            assert!(
                Cli::try_parse_from([
                    "vnet",
                    "subnet",
                    "create",
                    "production/frontend",
                    "--cidr",
                    cidr,
                ])
                .is_ok()
            );
        }
    }

    #[test]
    fn authoring_cli_rejects_malformed_subnet_targets_and_cidrs() {
        for target in [
            "production",
            "/frontend",
            "production/",
            "production/app/extra",
            "bad name/app",
        ] {
            assert!(
                Cli::try_parse_from([
                    "vnet",
                    "subnet",
                    "create",
                    target,
                    "--cidr",
                    "10.100.1.0/24",
                ])
                .is_err(),
                "accepted {target}"
            );
        }
        assert!(Cli::try_parse_from(["vnet", "create", "production", "--cidr", "bad"]).is_err());
    }

    #[test]
    fn authoring_creates_safe_dual_family_networks_and_rejects_overwrite() {
        let store = Store::in_memory().unwrap();
        let publisher = AuthorityPublisher::default();
        for (name, cidr) in [("four", "10.100.0.0/16"), ("six", "fd00:100::/48")] {
            let result = create_network(&store, &publisher, name, cidr.parse().unwrap()).unwrap();
            assert_eq!(result.revision, 1);
            let (_, config) = store.get_network(name).unwrap();
            assert_eq!(config.network.cidr.to_string(), cidr);
            assert_eq!(config.network.default_policy, "deny");
            assert_eq!(config.network.encryption, "wireguard");
            assert!(config.subnets.is_empty());
            assert!(config.policies.is_empty());
            assert!(config.gateway.is_none());
            assert!(config.dns.is_none());
            let original = serde_json::to_value(&config).unwrap();
            assert!(
                create_network(&store, &publisher, name, "192.0.2.0/24".parse().unwrap()).is_err()
            );
            let (revision, config) = store.get_network(name).unwrap();
            assert_eq!(revision, 1);
            assert_eq!(serde_json::to_value(config).unwrap(), original);
        }
        for (name, cidr) in [
            ("bad name", "10.0.0.0/16"),
            ("hostbits", "10.0.0.1/16"),
            ("reserved", "169.254.0.0/16"),
        ] {
            assert!(create_network(&store, &publisher, name, cidr.parse().unwrap()).is_err());
            assert!(store.get_network(name).is_err());
        }
        let events = store.audit_events(None, 20).unwrap();
        // The invalid name is also an invalid audit target and is rejected
        // before inserting a row; the six valid targets are durably audited.
        assert_eq!(events.len(), 6);
        assert_eq!(
            events
                .iter()
                .filter(|event| event.outcome == Some(vnet_controller::LocalAuditOutcome::Accepted))
                .count(),
            2
        );
    }

    #[test]
    fn authoring_subnet_validation_preserves_revision_and_supports_ipv6() {
        let store = Store::in_memory().unwrap();
        let publisher = AuthorityPublisher::default();
        for (name, network, subnet) in [
            ("four", "10.100.0.0/16", "10.100.1.0/24"),
            ("six", "fd00:100::/48", "fd00:100:0:1::/64"),
        ] {
            create_network(&store, &publisher, name, network.parse().unwrap()).unwrap();
            let target = parse_subnet_target(&format!("{name}/app")).unwrap();
            let result =
                create_subnet(&store, &publisher, &target, subnet.parse().unwrap()).unwrap();
            assert_eq!(result.revision, 2);
            assert!(create_subnet(&store, &publisher, &target, subnet.parse().unwrap()).is_err());
            assert_eq!(store.get_network(name).unwrap().0, 2);
        }
        for (name, cidr) in [
            ("overlap", "10.100.1.0/25"),
            ("outside", "10.101.1.0/24"),
            ("hostbits", "10.100.2.1/24"),
            ("wrongfamily", "fd00:100:0:2::/64"),
            ("bad name", "10.100.2.0/24"),
        ] {
            let (_, before) = store.get_network("four").unwrap();
            assert!(
                persist_subnet_create(&store, before.clone(), 2, name, cidr.parse().unwrap())
                    .is_err()
            );
            let (revision, after) = store.get_network("four").unwrap();
            assert_eq!(revision, 2);
            assert_eq!(
                serde_json::to_value(after).unwrap(),
                serde_json::to_value(before).unwrap()
            );
        }
        let missing = parse_subnet_target("missing/app").unwrap();
        assert!(
            create_subnet(&store, &publisher, &missing, "10.0.1.0/24".parse().unwrap()).is_err()
        );
    }

    #[test]
    fn authoring_subnet_preserves_unrelated_config_and_rejects_stale_update() {
        let store = Store::in_memory().unwrap();
        let publisher = AuthorityPublisher::default();
        let mut initial = valid_exposure_config("preserved");
        initial.dns = Some(vnet_core::DnsSpec {
            enabled: true,
            domain: "preserved.vnet.internal".into(),
            forwarding: vec![],
        });
        initial.policies.push(PolicySpec {
            name: "web".into(),
            source: "app".into(),
            destination: "app".into(),
            source_endpoint_id: None,
            destination_endpoint_id: None,
            protocol: Protocol::Tcp,
            ports: vec![8080],
            action: PolicyAction::Allow,
        });
        initial.peering_policies.push(vnet_core::PeeringPolicySpec {
            name: "peer-web".into(),
            source_network: "preserved".into(),
            source_subnet: "app".into(),
            destination_network: "peer".into(),
            destination_subnet: "app".into(),
            source_endpoint_id: None,
            destination_endpoint_id: None,
            protocol: Protocol::Tcp,
            ports: vec![8080],
            action: PolicyAction::Allow,
        });
        store.apply(&initial).unwrap();
        let endpoint = store.create_endpoint("preserved", "app", "worker").unwrap();
        let (stale_revision, stale_config) = store.get_network("preserved").unwrap();
        let result = create_subnet(
            &store,
            &publisher,
            &parse_subnet_target("preserved/backend").unwrap(),
            "10.0.2.0/24".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(result.revision, stale_revision + 1);
        let (_, saved) = store.get_network("preserved").unwrap();
        let mut expected = initial;
        expected.subnets.push(SubnetSpec {
            name: "backend".into(),
            cidr: "10.0.2.0/24".parse().unwrap(),
        });
        assert_eq!(
            serde_json::to_value(&saved).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert_eq!(
            store.endpoints(Some("preserved")).unwrap()[0].id,
            endpoint.id
        );
        assert!(
            persist_subnet_create(
                &store,
                stale_config,
                stale_revision,
                "stale",
                "10.0.3.0/24".parse().unwrap()
            )
            .is_err()
        );
        let (revision, after) = store.get_network("preserved").unwrap();
        assert_eq!(revision, result.revision);
        assert_eq!(
            serde_json::to_value(after).unwrap(),
            serde_json::to_value(&saved).unwrap()
        );
        let event = store.audit_events(None, 1).unwrap().remove(0);
        assert_eq!(event.revision, Some(result.revision));
        assert_eq!(
            event.outcome,
            Some(vnet_controller::LocalAuditOutcome::Accepted)
        );
        for (target, cidr) in [
            ("preserved/overlap", "10.0.1.128/25"),
            ("preserved/outside", "10.1.0.0/24"),
            ("preserved/hostbits", "10.0.3.1/24"),
            ("preserved/backend", "10.0.4.0/24"),
        ] {
            assert!(
                create_subnet(
                    &store,
                    &publisher,
                    &parse_subnet_target(target).unwrap(),
                    cidr.parse().unwrap(),
                )
                .is_err()
            );
            let (revision, unchanged) = store.get_network("preserved").unwrap();
            assert_eq!(revision, result.revision);
            assert_eq!(
                serde_json::to_value(unchanged).unwrap(),
                serde_json::to_value(&saved).unwrap()
            );
            assert_eq!(
                store.endpoints(Some("preserved")).unwrap()[0].id,
                endpoint.id
            );
            let rejected = store.audit_events(None, 1).unwrap().remove(0);
            assert_eq!(
                rejected.outcome,
                Some(vnet_controller::LocalAuditOutcome::Rejected)
            );
            assert_eq!(rejected.revision, None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn authoring_requests_helper_reconciliation_for_each_exact_revision() {
        use std::os::unix::net::UnixListener;
        use vnet_helper_protocol::{
            Operation, Receipt, Request, Response, VERSION, read_frame, write_frame,
        };
        let socket = std::env::temp_dir().join(format!(
            "vnet-author-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let store = Store::in_memory().unwrap();
        let peer_store = store.clone();
        let responder = std::thread::spawn(move || {
            for revision in [1, 2] {
                let (mut stream, _) = listener.accept().unwrap();
                let request: Request =
                    serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                assert_eq!(
                    request.operation,
                    Operation::ReconcileNetwork {
                        network: "authored".into()
                    }
                );
                assert_eq!(peer_store.get_network("authored").unwrap().0, revision);
                peer_store
                    .record_reconciliation(
                        "authored",
                        revision,
                        revision,
                        Some(revision),
                        "applied",
                        None,
                    )
                    .unwrap();
                let response = Response {
                    version: VERSION,
                    request_id: request.request_id,
                    result: Ok(Receipt {
                        revision,
                        status: vnet_helper_protocol::ReconcileStatus::Applied,
                        vm_endpoint: None,
                    }),
                };
                write_frame(&mut stream, &serde_json::to_vec(&response).unwrap()).unwrap();
            }
        });
        let publisher = AuthorityPublisher::default();
        let result = create_network(
            &store,
            &publisher,
            "authored",
            "10.100.0.0/16".parse().unwrap(),
        )
        .unwrap();
        reconcile_applied_network(&store, &publisher, &socket, &result).unwrap();
        let result = create_subnet(
            &store,
            &publisher,
            &parse_subnet_target("authored/app").unwrap(),
            "10.100.1.0/24".parse().unwrap(),
        )
        .unwrap();
        reconcile_applied_network(&store, &publisher, &socket, &result).unwrap();
        responder.join().unwrap();
        fs::remove_file(socket).unwrap();
        assert_eq!(
            store
                .reconciliation_status("authored")
                .unwrap()
                .unwrap()
                .applied_revision,
            Some(2)
        );
    }

    #[test]
    fn missing_decision_audit_database_is_not_created_by_read_path() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-cli-decision-audit-missing-{}-{suffix}.sqlite",
            std::process::id()
        ));
        assert!(open_decision_audit_if_present(&path).unwrap().is_none());
        assert!(!path.exists());
    }

    #[test]
    fn decision_audit_cli_accepts_read_only_pagination_options() {
        let cli = Cli::try_parse_from([
            "vnet",
            "--decision-audit-db",
            "decisions.sqlite",
            "decision-audit",
            "events",
            "--before-id",
            "42",
            "--limit",
            "25",
        ])
        .unwrap();
        assert_eq!(cli.decision_audit_db, PathBuf::from("decisions.sqlite"));
        assert!(matches!(
            cli.command,
            Command::DecisionAudit {
                command: DecisionAuditCommand::Events {
                    before_id: Some(42),
                    limit: 25
                }
            }
        ));
    }

    #[test]
    fn local_mutation_rejections_are_recorded_with_the_os_actor() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-cli-local-audit-{}-{suffix}.sqlite",
            std::process::id()
        ));
        let store = Store::open(&path).unwrap();
        let result = audit_local_mutation(
            &store,
            vnet_controller::LocalAuditOperation::EndpointCreate,
            "blue/web",
            || anyhow::bail!("simulated allocation rejection"),
            |_: &()| None,
        );
        assert!(result.is_err());
        let events = store.audit_events(None, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].source, vnet_controller::AuditSource::Cli);
        assert_eq!(events[0].actor_uid, Some(effective_uid()));
        assert_eq!(
            events[0].operation,
            Some(vnet_controller::LocalAuditOperation::EndpointCreate)
        );
        assert_eq!(
            events[0].outcome,
            Some(vnet_controller::LocalAuditOutcome::Rejected)
        );
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn state_backup_isolated_restore_preserves_revocations_and_controller_identity() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("vnet-backup-{}-{suffix}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let controller_path = root.join("controller.sqlite");
        let identity_path = root.join("identity.sqlite");
        let output = root.join("snapshot");
        let controller = Store::open(&controller_path).unwrap();
        controller
            .set_authority_controller("restore-drill-controller")
            .unwrap();
        controller.apply(&config("backup-net")).unwrap();
        let active_endpoint = controller
            .create_endpoint("backup-net", "app", "active")
            .unwrap();
        let retired_endpoint = controller
            .create_endpoint("backup-net", "app", "retiring")
            .unwrap();
        controller
            .request_endpoint_removal("backup-net", "retiring")
            .unwrap();
        let audit_id = controller
            .record_local_audit_start(&vnet_controller::LocalAuditEvent {
                occurred_at: 1_900_000_000,
                request_id: "backup-drill-request".into(),
                actor_uid: 1000,
                operation: vnet_controller::LocalAuditOperation::EndpointDelete,
                target: "backup-net/retiring".into(),
            })
            .unwrap();
        controller
            .complete_local_audit_event(
                audit_id,
                1_900_000_001,
                vnet_controller::LocalAuditOutcome::Accepted,
                Some(2),
            )
            .unwrap();
        let identity = IdentityStore::open(&identity_path).unwrap();
        let token = identity
            .issue_enrollment(
                "backup-net",
                "revoked-node",
                &["10.90.0.0/24".parse().unwrap()],
                2_000_000_000,
            )
            .unwrap();
        identity
            .enroll(
                &token.secret,
                &vnet_overlay::PrivateKey::parse("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
                    .unwrap()
                    .public_key()
                    .to_string(),
                1_900_000_000,
            )
            .unwrap();
        identity.revoke("revoked-node").unwrap();

        backup_state(
            &controller_path,
            &identity_path,
            &output,
            &publication_lock(&controller_path, None).unwrap(),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&output).unwrap().permissions().mode() & 0o777,
                0o700
            );
            for file in ["controller.sqlite", "identity.sqlite", "manifest.json"] {
                assert_eq!(
                    fs::metadata(output.join(file))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600,
                    "unexpected mode for {file}"
                );
            }
        }

        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["version"], 1);
        assert_eq!(manifest["controller_identity"], "restore-drill-controller");
        for db in ["controller.sqlite", "identity.sqlite"] {
            let bytes = fs::read(output.join(db)).unwrap();
            assert_eq!(
                manifest["databases"][db],
                format!("sha256:{}", hex_sha256(&bytes))
            );
        }
        let restored_controller = Store::open_existing(output.join("controller.sqlite")).unwrap();
        assert_eq!(
            restored_controller
                .authority_controller()
                .unwrap()
                .as_deref(),
            Some("restore-drill-controller")
        );
        assert!(
            restored_controller
                .networks()
                .unwrap()
                .iter()
                .any(|(name, _, _)| name == "backup-net")
        );
        let restored_state = restored_controller
            .desired_states()
            .unwrap()
            .into_iter()
            .find(|state| state.name() == "backup-net")
            .unwrap();
        let vnet_controller::DesiredState::Present(restored_state) = restored_state else {
            panic!("expected restored network state")
        };
        assert_eq!(restored_state.endpoints, vec![active_endpoint]);
        assert_eq!(restored_state.removed_endpoints, vec![retired_endpoint]);
        let restored_audit = restored_controller.audit_events(None, 10).unwrap();
        assert!(
            restored_audit
                .iter()
                .any(|event| event.request_id == "backup-drill-request"
                    && event.target == "backup-net/retiring")
        );
        let restored_identity = IdentityStore::open(output.join("identity.sqlite")).unwrap();
        assert!(
            restored_identity
                .authorized_peers("backup-net")
                .unwrap()
                .is_empty()
        );
        assert!(
            backup_state(
                &controller_path,
                &identity_path,
                &output,
                &publication_lock(&controller_path, None).unwrap()
            )
            .is_err()
        );

        drop(restored_identity);
        drop(restored_controller);
        drop(identity);
        drop(controller);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn state_backup_rejects_missing_database_without_creating_it() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "vnet-backup-missing-{}-{suffix}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let controller = root.join("controller.sqlite");
        let identity = root.join("identity.sqlite");
        let lock = vnet_api::PublicationLock::new(root.join("controller.lock"));
        assert!(backup_state(&controller, &identity, &root.join("snapshot"), &lock).is_err());
        assert!(!controller.exists());
        assert!(!identity.exists());
        assert!(!root.join("snapshot").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn accepted_local_mutations_record_the_committed_revision() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-cli-local-audit-accepted-{}-{suffix}.sqlite",
            std::process::id()
        ));
        let store = Store::open(&path).unwrap();
        let revision = audit_local_mutation(
            &store,
            vnet_controller::LocalAuditOperation::NetworkApply,
            "blue",
            || Ok(7_i64),
            |revision| Some(*revision),
        )
        .unwrap();
        assert_eq!(revision, 7);
        let event = &store.audit_events(None, 10).unwrap()[0];
        assert_eq!(
            event.outcome,
            Some(vnet_controller::LocalAuditOutcome::Accepted)
        );
        assert_eq!(event.revision, Some(7));
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn local_doctor_allows_missing_optional_kernel_features() {
        let missing = |component| vnet_dataplane::Diagnostic {
            component,
            available: false,
            detail: String::new(),
        };
        assert!(local_network_available(&[
            missing("SO_PEERPIDFD"),
            missing("wg")
        ]));
        assert!(!local_network_available(&[missing("CAP_NET_ADMIN")]));
    }

    #[test]
    fn helper_fallback_is_limited_to_unavailable_service_for_root() {
        use helper_client::HelperClientError as Error;

        assert!(root_fallback_allowed(&Error::Unavailable, 0));
        assert!(!root_fallback_allowed(&Error::Unavailable, 1000));
        for error in [
            Error::Timeout,
            Error::ConnectionFailed,
            Error::MalformedResponse,
            Error::InvalidResponse,
            Error::UnexpectedReceipt,
            Error::Service(vnet_helper_protocol::ProtocolError::Unauthorized),
        ] {
            assert!(!root_fallback_allowed(&error, 0));
        }
    }

    #[test]
    fn local_run_uses_helper_and_remote_authority_keeps_existing_path() {
        assert!(use_local_run_helper(false));
        assert!(!use_local_run_helper(true));
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires a local network writer"]
    fn direct_vm_reconciliation_preserves_endpoint_and_network_tombstones() {
        let network = format!("vm-fallback-{}", std::process::id());
        let store = Store::in_memory().unwrap();
        store.apply(&config(&network)).unwrap();
        store
            .create_vm_endpoint(
                &network,
                "app",
                "guest",
                "bccd0000-1000-2000-3000-000000000001",
                "52:54:00:11:22:33",
                None,
            )
            .unwrap();
        let publisher = AuthorityPublisher::default();
        let refused_run_preserves_state = || {
            let present = || {
                let Some(vnet_controller::DesiredState::Present(state)) =
                    store.desired_state(&network).unwrap()
                else {
                    panic!("expected present network")
                };
                state
            };
            let before = present();
            let refused = run_workload_direct(
                &store,
                &publisher,
                &network,
                "app",
                "ephemeral",
                &["/bin/true".into()],
            )
            .unwrap_err();
            assert!(format!("{refused:#}").contains("helper"), "{refused}");
            let after = present();
            assert_eq!(after.revision, before.revision);
            assert_eq!(after.endpoints, before.endpoints);
            assert_eq!(after.removed_endpoints, before.removed_endpoints);
        };
        refused_run_preserves_state();
        store.request_endpoint_removal(&network, "guest").unwrap();
        refused_run_preserves_state();
        let revision = store.desired_state(&network).unwrap().unwrap().revision();
        let refused = reconcile_local_direct(
            &store,
            &publisher,
            &network,
            revision,
            &vnet_helper_protocol::ReconcileStatus::Applied,
        )
        .unwrap_err();
        assert!(refused.to_string().contains("helper"), "{refused}");
        let writer = vnet_dataplane::NetworkWriter::acquire(&network).unwrap();
        let refused = reconcile_held(&store, &network, &writer).unwrap_err();
        assert!(refused.to_string().contains("helper"), "{refused}");
        drop(writer);
        let Some(vnet_controller::DesiredState::Present(state)) =
            store.desired_state(&network).unwrap()
        else {
            panic!()
        };
        assert_eq!(state.removed_endpoints.len(), 1);
        store.request_network_removal(&network).unwrap();
        let revision = store.desired_state(&network).unwrap().unwrap().revision();
        let refused = reconcile_local_direct(
            &store,
            &publisher,
            &network,
            revision,
            &vnet_helper_protocol::ReconcileStatus::Removed,
        )
        .unwrap_err();
        assert!(refused.to_string().contains("helper"), "{refused}");
        assert!(matches!(
            store.desired_state(&network).unwrap(),
            Some(vnet_controller::DesiredState::Removed(_))
        ));
    }

    fn config(name: &str) -> NetworkConfig {
        NetworkConfig {
            network: NetworkSpec {
                name: name.into(),
                cidr: IpNet::from_str("10.0.0.0/16").unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![SubnetSpec {
                name: "app".into(),
                cidr: IpNet::from_str("10.0.1.0/24").unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: Some(GatewaySpec {
                enabled: false,
                node_identity: None,
                nat: false,
                uplink_interface: None,
                ingress: vec![],
                egress: vec![],
            }),
        }
    }

    fn valid_exposure_config(name: &str) -> NetworkConfig {
        let mut config = config(name);
        config.gateway = Some(GatewaySpec {
            enabled: true,
            node_identity: Some("gateway-a".into()),
            nat: true,
            uplink_interface: Some("uplink0".into()),
            ingress: vec![],
            egress: vec![vnet_core::EgressRuleSpec {
                name: "web-out".into(),
                source: "app".into(),
                destination: "0.0.0.0/0".parse().unwrap(),
                protocol: Protocol::Tcp,
                ports: vec![443],
            }],
        });
        config
    }

    fn exposure_rule() -> IngressRuleSpec {
        IngressRuleSpec {
            endpoint: "web".into(),
            external_address: "192.0.2.20".parse().unwrap(),
            protocol: Protocol::Tcp,
            external_port: 443,
            target_port: 8443,
        }
    }

    #[test]
    fn exposure_protocol_parser_accepts_only_tcp_and_udp() {
        assert_eq!(parse_exposure_protocol("tcp").unwrap(), Protocol::Tcp);
        assert_eq!(parse_exposure_protocol("udp").unwrap(), Protocol::Udp);
        assert!(parse_exposure_protocol("icmp").is_err());
        assert!(parse_exposure_protocol("TCP").is_err());
    }

    #[test]
    fn exposure_target_must_be_assigned_to_gateway_node() {
        let store = Store::in_memory().unwrap();
        store.apply(&config("remote")).unwrap();
        let endpoint = store.create_endpoint("remote", "app", "web").unwrap();
        store.set_authority_controller("controller-a").unwrap();

        assert!(store.authority_controller().unwrap().is_some());
        assert!(require_gateway_target_assignment(&store, "remote", "web", "gateway-a").is_err());
        store
            .set_agent_endpoints("gateway-a", "remote", std::slice::from_ref(&endpoint.id))
            .unwrap();
        require_gateway_target_assignment(&store, "remote", "web", "gateway-a").unwrap();
    }

    #[test]
    fn exposure_add_rejects_missing_gateway_owner() {
        let mut config = valid_exposure_config("no-owner");
        config.gateway.as_mut().unwrap().node_identity = None;
        let error = configured_gateway_owner(&config, "no-owner").unwrap_err();
        assert!(error.to_string().contains("no node identity"));
    }

    #[test]
    fn exposure_mutation_rejects_unavailable_network() {
        let database = std::env::temp_dir().join(format!(
            "vnet-cli-expose-missing-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let identity_database = database.with_extension("identity.db");
        let store = Store::open(&database).unwrap();
        let publisher =
            AuthorityPublisher::for_store(&database, &identity_database, &store, None).unwrap();
        let result = mutate_exposure(&store, &publisher, "missing", |_| {
            panic!("the update closure must not run for an unavailable network")
        });
        assert!(result.is_err());
    }

    #[test]
    fn repeated_exposure_removal_returns_error_without_advancing_revision() {
        let database = std::env::temp_dir().join(format!(
            "vnet-cli-expose-remove-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let identity_database = database.with_extension("identity.db");
        let store = Store::open(&database).unwrap();
        let mut initial = valid_exposure_config("remove");
        initial
            .gateway
            .as_mut()
            .unwrap()
            .ingress
            .push(exposure_rule());
        store.apply(&initial).unwrap();
        let publisher =
            AuthorityPublisher::for_store(&database, &identity_database, &store, None).unwrap();

        assert_eq!(
            mutate_exposure(&store, &publisher, "remove", |config| {
                remove_ingress_rule(
                    config,
                    "remove",
                    "192.0.2.20".parse().unwrap(),
                    443,
                    Protocol::Tcp,
                )
            })
            .unwrap(),
            2
        );
        assert!(
            mutate_exposure(&store, &publisher, "remove", |config| {
                remove_ingress_rule(
                    config,
                    "remove",
                    "192.0.2.20".parse().unwrap(),
                    443,
                    Protocol::Tcp,
                )
            })
            .is_err()
        );
        let (revision, config) = stored_network(&store, "remove").unwrap();
        assert_eq!(revision, 2);
        let gateway = config.gateway.unwrap();
        assert!(gateway.ingress.is_empty());
        assert_eq!(gateway.egress.len(), 1);
    }

    #[test]
    fn exposure_removing_final_ingress_clears_ingress_only_gateway() {
        let database = std::env::temp_dir().join(format!(
            "vnet-cli-expose-final-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let identity_database = database.with_extension("identity.db");
        let store = Store::open(&database).unwrap();
        let mut initial = valid_exposure_config("final-ingress");
        let gateway = initial.gateway.as_mut().unwrap();
        gateway.nat = false;
        gateway.egress.clear();
        gateway.ingress.push(exposure_rule());
        store.apply(&initial).unwrap();
        let publisher =
            AuthorityPublisher::for_store(&database, &identity_database, &store, None).unwrap();

        assert_eq!(
            mutate_exposure(&store, &publisher, "final-ingress", |config| {
                remove_ingress_rule(
                    config,
                    "final-ingress",
                    "192.0.2.20".parse().unwrap(),
                    443,
                    Protocol::Tcp,
                )
            })
            .unwrap(),
            2
        );
        let (revision, config) = stored_network(&store, "final-ingress").unwrap();
        assert_eq!(revision, 2);
        assert!(config.gateway.is_none());
    }

    #[test]
    fn stale_exposure_revision_does_not_overwrite_concurrent_network_update() {
        let store = Store::in_memory().unwrap();
        store.apply(&valid_exposure_config("cas")).unwrap();
        let (stale_revision, stale_config) = store.get_network("cas").unwrap();

        let mut concurrent = valid_exposure_config("cas");
        concurrent.policies.push(PolicySpec {
            name: "allow-app".into(),
            source: "app".into(),
            destination: "app".into(),
            source_endpoint_id: None,
            destination_endpoint_id: None,
            protocol: Protocol::Tcp,
            ports: vec![8080],
            action: PolicyAction::Allow,
        });
        store
            .apply_if_revision(&concurrent, Some(stale_revision))
            .unwrap();

        assert!(
            persist_exposure_update(&store, stale_config, stale_revision, |config| {
                config
                    .gateway
                    .as_mut()
                    .unwrap()
                    .ingress
                    .push(exposure_rule());
                Ok(())
            })
            .is_err()
        );
        let (revision, saved) = store.get_network("cas").unwrap();
        assert_eq!(revision, stale_revision + 1);
        assert_eq!(saved.policies.len(), 1);
        assert!(saved.gateway.unwrap().ingress.is_empty());
    }

    #[test]
    fn exposure_mutations_use_current_revision_and_update_config() {
        let database = std::env::temp_dir().join(format!(
            "vnet-cli-expose-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let identity_database = database.with_extension("identity.db");
        let store = Store::open(&database).unwrap();
        let initial = valid_exposure_config("expose");
        store.apply(&initial).unwrap();
        let publisher =
            AuthorityPublisher::for_store(&database, &identity_database, &store, None).unwrap();
        let rule = exposure_rule();
        assert_eq!(
            mutate_exposure(&store, &publisher, "expose", |current| {
                current.gateway.as_mut().unwrap().ingress.push(rule.clone());
                Ok(())
            })
            .unwrap(),
            2
        );
        let saved_rule = stored_network(&store, "expose")
            .unwrap()
            .1
            .gateway
            .unwrap()
            .ingress
            .remove(0);
        assert_eq!(saved_rule.endpoint, rule.endpoint);
        assert_eq!(saved_rule.external_port, rule.external_port);
        assert_eq!(saved_rule.target_port, rule.target_port);

        assert_eq!(
            mutate_exposure(&store, &publisher, "expose", |current| {
                current
                    .gateway
                    .as_mut()
                    .unwrap()
                    .ingress
                    .retain(|existing| existing.endpoint != rule.endpoint);
                Ok(())
            })
            .unwrap(),
            3
        );
        assert!(
            stored_network(&store, "expose")
                .unwrap()
                .1
                .gateway
                .unwrap()
                .ingress
                .is_empty()
        );
    }

    #[test]
    fn cli_mutations_publish_locked_remote_authority_changes() {
        const KEY_A: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
        let database = std::env::temp_dir().join(format!(
            "vnet-cli-authority-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let identity_database = database.with_extension("identity.db");
        let store = Store::open(&database).unwrap();
        let identities = IdentityStore::open(&identity_database).unwrap();
        store.set_authority_controller("controller-a").unwrap();
        let publisher =
            AuthorityPublisher::for_store(&database, &identity_database, &store, None).unwrap();
        create_network(&store, &publisher, "remote", "10.0.0.0/16".parse().unwrap()).unwrap();
        create_subnet(
            &store,
            &publisher,
            &parse_subnet_target("remote/app").unwrap(),
            "10.0.1.0/24".parse().unwrap(),
        )
        .unwrap();
        let token = identities
            .issue_enrollment(
                "remote",
                "node-a",
                &[IpNet::from_str("10.0.1.0/24").unwrap()],
                500,
            )
            .unwrap();
        identities.enroll(&token.secret, KEY_A, 100).unwrap();
        let publisher =
            AuthorityPublisher::for_store(&database, &identity_database, &store, None).unwrap();

        let authored = create_subnet(
            &store,
            &publisher,
            &parse_subnet_target("remote/backend").unwrap(),
            "10.0.2.0/24".parse().unwrap(),
        )
        .unwrap();
        let published: serde_json::Value = serde_json::from_str(
            &store
                .current_authority("node-a", "remote")
                .unwrap()
                .unwrap()
                .payload,
        )
        .unwrap();
        assert_eq!(published["networkConfig"]["subnets"][1]["name"], "backend");
        assert_eq!(store.get_network("remote").unwrap().0, authored.revision);
        // Controller-managed networks publish snapshots without invoking the
        // local helper, even if its socket is unavailable.
        reconcile_applied_network(
            &store,
            &publisher,
            Path::new("/missing-authoring-helper.sock"),
            &authored,
        )
        .unwrap();

        let mut changed = config("remote");
        changed.policies.push(vnet_core::PolicySpec {
            name: "allow-http".into(),
            source: "app".into(),
            destination: "app".into(),
            source_endpoint_id: None,
            destination_endpoint_id: None,
            protocol: vnet_core::Protocol::Tcp,
            ports: vec![8080],
            action: vnet_core::PolicyAction::Allow,
        });
        publisher
            .mutate_network(&store, "remote", || Ok(store.apply(&changed)?))
            .unwrap();
        let snapshot = |store: &Store| -> serde_json::Value {
            serde_json::from_str(
                &store
                    .current_authority("node-a", "remote")
                    .unwrap()
                    .unwrap()
                    .payload,
            )
            .unwrap()
        };
        assert_eq!(
            snapshot(&store)["networkConfig"]["policies"][0]["ports"][0],
            8080
        );

        let endpoint = publisher
            .mutate_network(&store, "remote", || {
                Ok(store.create_endpoint("remote", "app", "api")?)
            })
            .unwrap();
        publisher
            .publish_after_network_mutation(&store, "remote", || {
                store.set_agent_endpoints(
                    "node-a",
                    "remote",
                    std::slice::from_ref(&endpoint.id),
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(snapshot(&store)["endpoints"][0]["id"], endpoint.id);

        publisher
            .publish_after_network_mutation(&store, "remote", || {
                Ok(store.request_endpoint_removal("remote", "api")?)
            })
            .unwrap();
        assert_eq!(snapshot(&store)["removedEndpoints"][0]["id"], endpoint.id);

        publisher
            .mutate_identity(
                &store,
                || Ok(identities.membership_networks("node-a")?),
                || {
                    Ok(identities.set_membership_endpoint(
                        Some("remote"),
                        "node-a",
                        "198.51.100.10:51820".parse().unwrap(),
                    )?)
                },
            )
            .unwrap();
        assert_eq!(
            snapshot(&store)["localNode"]["endpoint"],
            "198.51.100.10:51820"
        );

        publisher
            .publish_after_network_mutation(&store, "remote", || {
                Ok(store.request_network_removal("remote")?)
            })
            .unwrap();
        assert_eq!(snapshot(&store)["state"], "withdrawn");
        assert_eq!(snapshot(&store)["endpoints"][0]["id"], endpoint.id);

        drop(publisher);
        drop(identities);
        drop(store);
        let mut publication_lock = database.clone();
        publication_lock
            .as_mut_os_string()
            .push(".publication.lock");
        for path in [
            database.clone(),
            identity_database.clone(),
            database.with_extension("sqlite-wal"),
            database.with_extension("sqlite-shm"),
            publication_lock,
            identity_database.with_extension("db-wal"),
            identity_database.with_extension("db-shm"),
        ] {
            let _ = fs::remove_file(path);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root, iproute2 and nftables"]
    fn guarded_cli_applies_api_endpoint_removals_and_records_failures() {
        use std::process::Command;

        struct Cleanup(String, Vec<vnet_core::Endpoint>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = vnet_dataplane::remove_network(&self.0, &self.1);
            }
        }
        struct Obstruction(PathBuf);
        impl Obstruction {
            fn create(path: PathBuf) -> Self {
                fs::File::create_new(&path).unwrap();
                Self(path)
            }
        }
        impl Drop for Obstruction {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }

        let network = format!("cli-endpoint-race-{}", std::process::id());
        let mut cleanup = Cleanup(network.clone(), Vec::new());
        let store = Store::in_memory().unwrap();
        let publisher = AuthorityPublisher::default();
        store.apply(&config(&network)).unwrap();
        let endpoint = create_endpoint(&store, &publisher, &network, "app", "worker").unwrap();
        cleanup.1.push(endpoint.clone());
        let endpoint_ns = vnet_dataplane::endpoint_namespace(&endpoint);
        let endpoint_mount = Path::new("/run/netns").join(&endpoint_ns);
        let router = vnet_dataplane::router_namespace_name(&network);
        assert!(endpoint_mount.exists());
        let forwarding = || {
            let output = Command::new("ip")
                .args([
                    "netns",
                    "exec",
                    &router,
                    "sysctl",
                    "-n",
                    "net.ipv4.ip_forward",
                    "net.ipv6.conf.all.forwarding",
                ])
                .output()
                .unwrap();
            assert!(output.status.success());
            String::from_utf8(output.stdout).unwrap()
        };
        let status = || store.reconciliation_status(&network).unwrap().unwrap();

        // Use the HTTP API's conditional desired-state operation with no agent tick.
        let previous = status().applied_revision.unwrap();
        store
            .remove_endpoint_if_revision(&network, "worker", previous)
            .unwrap();
        fs::create_dir_all("/etc/netns").unwrap();
        let obstruction = Obstruction::create(Path::new("/etc/netns").join(&endpoint_ns));
        assert!(reconcile(&store, &network).is_err());
        assert_eq!(forwarding(), "0\n0\n");
        assert_eq!(status().status, "error");
        assert_eq!(status().applied_revision, Some(previous));
        assert_eq!(status().observed_revision, previous + 1);
        let Some(vnet_controller::DesiredState::Present(pending)) =
            store.desired_state(&network).unwrap()
        else {
            panic!("missing desired state");
        };
        assert_eq!(pending.removed_endpoints.len(), 1);
        drop(obstruction);

        // A direct delete retry consumes the persisted tombstone and restores forwarding.
        remove_endpoint(&store, &publisher, &network, "worker").unwrap();
        assert!(!endpoint_mount.exists());
        assert_eq!(forwarding(), "1\n1\n");
        let Some(vnet_controller::DesiredState::Present(applied)) =
            store.desired_state(&network).unwrap()
        else {
            panic!("missing desired state");
        };
        assert!(applied.removed_endpoints.is_empty());
        assert_eq!(status().applied_revision, Some(applied.revision));

        // A control failure at an already-applied revision must invalidate its success status.
        let socket = Path::new("/run/vnet-dns-control").join(format!("{router}.sock"));
        let obstruction = Obstruction::create(socket);
        assert!(reconcile(&store, &network).is_err());
        assert_eq!(forwarding(), "0\n0\n");
        assert_eq!(status().status, "error");
        assert_eq!(status().observed_revision, applied.revision);
        assert_eq!(status().applied_revision, Some(applied.revision));
        drop(obstruction);
        reconcile(&store, &network).unwrap();
        assert_eq!(status().status, "applied");
        assert!(status().error.is_none());
    }

    #[test]
    fn stats_count_present_networks_endpoints_and_reconciliation_state() {
        let store = Store::in_memory().unwrap();
        store.apply(&config("applied")).unwrap();
        store.apply(&config("pending")).unwrap();
        store.apply(&config("failed")).unwrap();
        store.create_endpoint("applied", "app", "web").unwrap();
        store.create_endpoint("applied", "app", "api").unwrap();
        store.create_endpoint("pending", "app", "worker").unwrap();
        let revisions: std::collections::HashMap<_, _> = store
            .networks()
            .unwrap()
            .into_iter()
            .map(|(name, revision, _)| (name, revision))
            .collect();
        let applied_revision = revisions["applied"];
        store
            .record_reconciliation(
                "applied",
                applied_revision,
                applied_revision,
                Some(applied_revision),
                "applied",
                None,
            )
            .unwrap();
        let failed_revision = revisions["failed"];
        store
            .record_reconciliation(
                "failed",
                failed_revision,
                failed_revision,
                None,
                "error",
                Some("apply failed"),
            )
            .unwrap();
        let stats = collect_stats(&store).unwrap();
        assert_eq!(
            stats,
            Stats {
                networks: 3,
                endpoints: 3,
                applied: 1,
                pending: 1,
                failed: 1,
            }
        );
    }

    #[test]
    fn prometheus_stats_export_state_and_live_policy_counters() {
        let stats = Stats {
            networks: 2,
            endpoints: 5,
            applied: 1,
            pending: 1,
            failed: 0,
        };
        let counters = vec![(
            "prod".into(),
            vnet_dataplane::PolicyCounter {
                policy: "web".into(),
                packets: 7,
                bytes: 512,
            },
        )];

        let output = format_prometheus_stats(&stats, &counters);
        assert!(output.contains("vnet_networks 2\n"));
        assert!(output.contains("vnet_endpoints 5\n"));
        assert!(output.contains("vnet_reconciliations{status=\"pending\"} 1\n"));
        assert!(output.contains("vnet_policy_packets{network=\"prod\",policy=\"web\"} 7\n"));
        assert!(output.contains("vnet_policy_bytes{network=\"prod\",policy=\"web\"} 512\n"));
    }

    #[test]
    fn prometheus_label_values_are_escaped() {
        assert_eq!(prometheus_escape_label("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn failed_present_reconciliation_is_counted_as_failed() {
        let store = Store::in_memory().unwrap();
        store.apply(&config("broken")).unwrap();
        store
            .record_reconciliation("broken", 1, 1, None, "error", Some("nft failed"))
            .unwrap();

        let stats = collect_stats(&store).unwrap();
        assert_eq!(stats.networks, 1);
        assert_eq!(stats.failed, 1);
        assert_eq!(stats.pending, 0);
    }

    #[test]
    fn stats_refuses_to_create_or_report_an_unavailable_database_as_empty() {
        let path = std::env::temp_dir().join(format!(
            "vnet-stats-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let error = require_state_database(&path).unwrap_err();
        assert!(error.to_string().contains("state database"));
        assert!(!path.exists());
    }

    #[test]
    fn policy_and_route_lists_show_desired_config_and_active_overlay_authorization() {
        const PUBLIC_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
        let store = Store::in_memory().unwrap();
        let mut network = config("listed");
        network.policies.push(vnet_core::PolicySpec {
            name: "web".into(),
            source: "app".into(),
            destination: "app".into(),
            source_endpoint_id: None,
            destination_endpoint_id: None,
            protocol: vnet_core::Protocol::Tcp,
            ports: vec![443],
            action: vnet_core::PolicyAction::Allow,
        });
        store.apply(&network).unwrap();

        let identities = IdentityStore::in_memory().unwrap();
        let token = identities
            .issue_enrollment("listed", "node-b", &["10.200.0.0/24".parse().unwrap()], 500)
            .unwrap();
        identities.enroll(&token.secret, PUBLIC_KEY, 100).unwrap();
        identities
            .set_membership_endpoint(
                Some("listed"),
                "node-b",
                "192.0.2.20:51820".parse().unwrap(),
            )
            .unwrap();

        let policies = collect_policies(&store, Some("listed")).unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0]["policy"]["name"], "web");
        assert!(
            collect_policies(&store, Some("missing"))
                .unwrap()
                .is_empty()
        );

        let nodes = collect_nodes(&store, &identities, None).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["network"], "listed");
        assert_eq!(nodes[0]["identity"], "node-b");
        assert_eq!(nodes[0]["state"], "active");
        assert_eq!(nodes[0]["endpoint"], "192.0.2.20:51820");
        assert!(
            collect_nodes(&store, &identities, Some("missing"))
                .unwrap()
                .is_empty()
        );

        let routes = collect_routes(&store, Some(&identities), Some("listed")).unwrap();
        assert!(routes.iter().any(|route| {
            route["kind"] == "local_subnet" && route["destination"] == "10.0.1.0/24"
        }));
        assert!(routes.iter().any(|route| {
            route["kind"] == "overlay_peer"
                && route["destination"] == "10.200.0.0/24"
                && route["peer"] == "node-b"
        }));
    }
}
