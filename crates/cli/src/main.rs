use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::{fs, path::PathBuf};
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
    Status,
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
    List {
        #[arg(long)]
        network: Option<String>,
    },
}

fn read_config(path: &PathBuf) -> Result<NetworkConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parse {}", path.display()))
}
fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Validate { file } => {
            let c = read_config(&file)?;
            validate_config(&c)?;
            println!("valid: {}", c.network.name);
        }
        Command::Apply { file } => {
            let c = read_config(&file)?;
            let result = Store::open(&cli.db)?.apply(&c)?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Status => {
            for (name, revision, cfg) in Store::open(&cli.db)?.networks()? {
                println!("{name}\trevision={revision}\tcidr={}", cfg.network.cidr);
            }
        }
        Command::Endpoint { command } => {
            let store = Store::open(&cli.db)?;
            match command {
                EndpointCommand::Create {
                    network,
                    subnet,
                    name,
                } => println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &store.create_endpoint(&network, &subnet, &name)?
                    )?
                ),
                EndpointCommand::List { network } => println!(
                    "{}",
                    serde_json::to_string_pretty(&store.endpoints(network.as_deref())?)?
                ),
            }
        }
    }
    Ok(())
}
