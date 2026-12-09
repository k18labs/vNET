use anyhow::{Context, Result, bail};
use clap::Parser;
use std::{path::PathBuf, time::Duration};
use vnet_agent::Agent;
#[cfg(target_os = "linux")]
use vnet_agent::{RemoteAgent, RemoteAgentConfig};
use vnet_controller::Store;

#[derive(Parser)]
#[command(
    name = "vnet-agent",
    version,
    about = "Reconcile local vNET desired state"
)]
struct Args {
    #[arg(long, env = "VNET_DB", default_value = "vnet.db")]
    db: PathBuf,
    /// Reconciliation interval in milliseconds.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
    interval_ms: u64,
    /// Reconcile all current state once and exit.
    #[arg(long)]
    once: bool,
    /// HTTPS base URL of the controller's mTLS agent API.
    #[arg(long, env = "VNET_REMOTE_CONTROLLER_URL")]
    remote_controller_url: Option<String>,
    /// Expected stable controller ID.
    #[arg(long, env = "VNET_REMOTE_CONTROLLER_ID")]
    remote_controller_id: Option<String>,
    /// Node identity enrolled with the controller.
    #[arg(long, env = "VNET_REMOTE_NODE")]
    remote_node: Option<String>,
    /// Network membership to reconcile.
    #[arg(long, env = "VNET_REMOTE_NETWORK")]
    remote_network: Option<String>,
    /// PEM certificate for verifying the controller server.
    #[arg(long, env = "VNET_REMOTE_CA_CERT")]
    remote_ca_certificate: Option<PathBuf>,
    /// PEM client certificate registered with the controller.
    #[arg(long, env = "VNET_REMOTE_CLIENT_CERT")]
    remote_client_certificate: Option<PathBuf>,
    /// PEM private key matching the remote client certificate.
    #[arg(long, env = "VNET_REMOTE_CLIENT_KEY")]
    remote_client_private_key: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let remote_values = [
        args.remote_controller_url.is_some(),
        args.remote_controller_id.is_some(),
        args.remote_node.is_some(),
        args.remote_network.is_some(),
        args.remote_ca_certificate.is_some(),
        args.remote_client_certificate.is_some(),
        args.remote_client_private_key.is_some(),
    ];
    #[cfg(target_os = "linux")]
    if remote_values.iter().any(|value| *value) {
        if remote_values.iter().any(|value| !*value) {
            bail!(
                "remote mode requires controller URL/ID, node, network, CA, client certificate, and client key"
            );
        }
        let remote = RemoteAgent::new(RemoteAgentConfig {
            controller_url: args.remote_controller_url.unwrap(),
            controller_id: args.remote_controller_id.unwrap(),
            node: args.remote_node.unwrap(),
            network: args.remote_network.unwrap(),
            ca_certificate: args.remote_ca_certificate.unwrap(),
            client_certificate: args.remote_client_certificate.unwrap(),
            client_private_key: args.remote_client_private_key.unwrap(),
        })
        .context("failed to configure remote agent")?;
        if args.once {
            remote.poll_once().await?;
            return Ok(());
        }
        eprintln!("vnet-agent following controller authority for the configured node and network");
        remote
            .run_until(Duration::from_millis(args.interval_ms), shutdown_signal())
            .await?;
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    if remote_values.iter().any(|value| *value) {
        bail!("remote agent mode requires Linux networking support");
    }
    let store = Store::open(args.db)?;
    let agent = Agent::new(store, Duration::from_millis(args.interval_ms))?;
    if args.once {
        agent.reconcile_once()?;
        return Ok(());
    }
    eprintln!(
        "vnet-agent reconciling local desired state every {} ms",
        args.interval_ms
    );
    agent.run_until(shutdown_signal()).await?;
    Ok(())
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(signal) => signal,
        Err(error) => {
            eprintln!("failed to register SIGTERM handler: {error}");
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = terminate.recv() => {},
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
