use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::{fs, path::PathBuf, process::ExitCode};
use vnet_controller::Store;
use vnet_core::{NetworkConfig, validate_config};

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
    },
    Doctor,
    Status,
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
        Command::Apply { file } => {
            let c = read_config(&file)?;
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
    }
    Ok(ExitCode::SUCCESS)
}
