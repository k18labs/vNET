use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};
use vnet_controller::Store;
use vnet_core::{NetworkConfig, validate_config};
use vnet_identity::IdentityStore;

#[derive(Parser)]
#[command(name = "vnet", version, about = "Manage self-hosted vNET networks")]
struct Cli {
    #[arg(long, env = "VNET_DB", default_value = "vnet.db")]
    db: PathBuf,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Validate {
        file: PathBuf,
    },
    Apply {
        file: PathBuf,
        /// Validate and summarize the desired configuration without saving or applying it.
        #[arg(long)]
        dry_run: bool,
    },
    Doctor,
    Status,
    /// Show a read-only snapshot of stored network and reconciliation counts.
    Stats,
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
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Manage a network's WireGuard overlay.
    Overlay {
        #[command(subcommand)]
        command: OverlayCommand,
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

fn require_state_database(path: &Path) -> Result<()> {
    if !path.is_file() {
        anyhow::bail!(
            "state database `{}` is unavailable; apply a network first or pass its path with --db",
            path.display()
        );
    }
    Ok(())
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
enum NetworkCommand {
    Delete { name: String },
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
    #[arg(long, value_name = "NODE_ID")]
    identity: String,
    #[arg(long, value_name = "PATH")]
    private_key_file: PathBuf,
    /// Local tunnel addresses to assign to the interface.
    #[arg(long, value_name = "CIDR", required = true, num_args = 1..)]
    address: Vec<ipnet::IpNet>,
    #[arg(long, value_name = "PORT")]
    listen_port: u16,
    #[arg(long, value_name = "NAME", default_value = "vnet-wg0")]
    interface: String,
}

#[cfg(target_os = "linux")]
fn read_wireguard_private_key(path: &Path) -> Result<vnet_overlay::PrivateKey> {
    use std::{
        io::Read,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    // A canonical key is 44 ASCII bytes, with an optional LF or CRLF.
    const MAX_KEY_BYTES: u64 = 46;
    let file = fs::OpenOptions::new()
        .read(true)
        // O_NONBLOCK lets us check the opened file type without blocking on a FIFO.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open WireGuard private key file {}", path.display()))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file(),
        "WireGuard private key file must be a regular file"
    );
    anyhow::ensure!(
        metadata.permissions().mode() & (0o7777 & !0o600) == 0,
        "WireGuard private key file must have mode 0600 or stricter"
    );
    anyhow::ensure!(
        metadata.len() <= MAX_KEY_BYTES,
        "WireGuard private key file size exceeds {MAX_KEY_BYTES} bytes"
    );

    let mut key = String::new();
    file.take(MAX_KEY_BYTES + 1)
        .read_to_string(&mut key)
        .with_context(|| format!("read WireGuard private key file {}", path.display()))?;
    anyhow::ensure!(
        key.len() as u64 <= MAX_KEY_BYTES,
        "WireGuard private key file size exceeds {MAX_KEY_BYTES} bytes"
    );
    if key.ends_with('\n') {
        key.pop();
        if key.ends_with('\r') {
            key.pop();
        }
    }
    Ok(vnet_overlay::PrivateKey::parse(key)?)
}

#[cfg(target_os = "linux")]
fn reconcile_overlay(db: &Path, args: OverlayReconcileArgs) -> Result<()> {
    use vnet_overlay::{
        InterfaceName, LinuxBackend, NamespaceName, OverlayContext, SocketNamespace,
    };

    require_state_database(db)?;
    let store = Store::open(db)?;
    store.get_network(&args.network)?;
    let key = read_wireguard_private_key(&args.private_key_file)?;
    let identity_db = db.with_extension("identity.db");
    let identities = IdentityStore::open(&identity_db)
        .with_context(|| format!("open identity database {}", identity_db.display()))?;
    let namespace = NamespaceName::new(vnet_dataplane::router_namespace_name(&args.network))?;
    let context = OverlayContext::new(InterfaceName::new(args.interface)?, Some(namespace), 254)
        .with_socket_namespace(SocketNamespace::Root);
    let context = context.with_owner(vnet_overlay::NodeIdentity::new(&args.identity)?);
    let namespace_path =
        Path::new("/run/netns").join(context.namespace().expect("router namespace"));
    // Without a namespace only input diagnostics are possible. Never apply a
    // configuration read without holding the writer lock.
    let lock = if namespace_path.try_exists()? {
        Some(vnet_dataplane::network_writer_lock(&args.network)?)
    } else {
        None
    };
    if lock.is_some() {
        store.get_network(&args.network)?;
    }
    let public_key = key.public_key();
    let desired = identities.overlay_config(
        &args.network,
        &args.identity,
        key,
        context.clone(),
        args.address.into_iter().collect(),
        Some(args.listen_port),
    );
    if matches!(
        desired,
        Err(vnet_identity::OverlayBridgeError::LocalIdentityNotActive(_))
    ) && lock.is_some()
        && identities.inactive_membership_key(&args.network, &args.identity, &public_key)?
    {
        LinuxBackend::new().retire_member(&context)?;
    }
    let desired = desired?;
    anyhow::ensure!(lock.is_some(), "router namespace does not exist");
    vnet_overlay::reconcile(&mut LinuxBackend::new(), &desired)?;
    println!("reconciled WireGuard overlay for {}", args.network);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn reconcile_overlay(_db: &Path, _args: OverlayReconcileArgs) -> Result<()> {
    require_linux()
}

fn require_linux() -> Result<()> {
    if !cfg!(target_os = "linux") {
        anyhow::bail!("vNET local networking commands require Linux; use WSL2 or a Linux host");
    }
    Ok(())
}

fn reconcile(store: &Store, network: &str) -> Result<()> {
    let (_, config) = store.get_network(network)?;
    let endpoints = store.endpoints(Some(network))?;
    vnet_dataplane::reconcile(&config, &endpoints)?;
    Ok(())
}

fn read_config(path: &PathBuf) -> Result<NetworkConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parse {}", path.display()))
}
fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Validate { file } => {
            let c = read_config(&file)?;
            validate_config(&c)?;
            println!("valid: {}", c.network.name);
        }
        Command::Apply { file, dry_run } => {
            let c = read_config(&file)?;
            validate_config(&c)?;
            if dry_run {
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
            let result = store.apply(&c)?;
            reconcile(&store, &result.network)?;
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
            let required_available = diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.component != "wg")
                .all(|diagnostic| diagnostic.available);
            if !required_available {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Status => {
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
        }
        Command::Stats => {
            require_state_database(&cli.db)?;
            let store = Store::open(&cli.db)
                .with_context(|| format!("open state database `{}`", cli.db.display()))?;
            let stats = collect_stats(&store)?;
            println!("Networks: {}", stats.networks);
            println!("Endpoints: {}", stats.endpoints);
            println!("Reconciliation:");
            println!("  applied: {}", stats.applied);
            println!("  pending: {}", stats.pending);
            println!("  failed:  {}", stats.failed);
        }
        Command::Run {
            network,
            subnet,
            name,
            command,
        } => {
            require_linux()?;
            let store = Store::open(&cli.db)?;
            let endpoint = store.create_endpoint(&network, &subnet, &name)?;
            if let Err(error) = reconcile(&store, &network) {
                let _ = vnet_dataplane::remove_endpoint(&endpoint);
                let _ = store.remove_endpoint(&network, &name);
                return Err(error);
            }
            let result = vnet_dataplane::run_in_endpoint(&endpoint, &command);
            let cleanup = (|| -> Result<()> {
                vnet_dataplane::remove_endpoint(&endpoint)?;
                store.remove_endpoint(&network, &name)?;
                reconcile(&store, &network)?;
                Ok(())
            })();
            cleanup?;
            return Ok(ExitCode::from(result? as u8));
        }
        Command::Network {
            command: NetworkCommand::Delete { name },
        } => {
            require_linux()?;
            let store = Store::open(&cli.db)?;
            let endpoints = store.endpoints(Some(&name))?;
            vnet_dataplane::remove_network(&name, &endpoints)?;
            store.remove_network(&name)?;
            println!("removed network {name}");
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
                    let endpoint = store.create_endpoint(&network, &subnet, &name)?;
                    if let Err(error) = reconcile(&store, &network) {
                        let _ = vnet_dataplane::remove_endpoint(&endpoint);
                        let _ = store.remove_endpoint(&network, &name);
                        return Err(error);
                    }
                    println!("{}", serde_json::to_string_pretty(&endpoint)?);
                }
                EndpointCommand::Delete { network, name } => {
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
                    vnet_dataplane::remove_endpoint(&endpoint)?;
                    store.remove_endpoint(&network, &name)?;
                    reconcile(&store, &network)?;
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
        Command::Overlay {
            command: OverlayCommand::Reconcile(args),
        } => reconcile_overlay(&cli.db, args)?,
        Command::Identity { command } => match command {
            IdentityCommand::Endpoint {
                network,
                identity,
                address,
            } => {
                let path = cli.db.with_extension("identity.db");
                let store = IdentityStore::open(&path)
                    .with_context(|| format!("open identity database `{}`", path.display()))?;
                store.set_membership_endpoint(network.as_deref(), &identity, address)?;
                println!("updated WireGuard endpoint for {identity} to {address}");
            }
        },
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use std::str::FromStr;
    use vnet_core::{GatewaySpec, NetworkSpec, SubnetSpec};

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
            dns: None,
            gateway: Some(GatewaySpec {
                enabled: false,
                nat: false,
            }),
        }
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
}
