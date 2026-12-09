use anyhow::Result;
use clap::Parser;
use std::{path::PathBuf, time::Duration};
use vnet_agent::Agent;
use vnet_controller::Store;

#[cfg(feature = "memguard")]
mod memguard_runtime;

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
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(feature = "memguard")]
    memguard_runtime::initialize()?;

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
