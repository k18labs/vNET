#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{Result, bail};
use clap::Parser;
use std::{path::PathBuf, time::Duration};
use vnet_agent::{Agent, DecisionAuditConfig};
#[cfg(target_os = "linux")]
use vnet_agent::{RemoteAgent, RemoteAgentConfig};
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
    /// Store privacy-limited first-flow decisions in this separate database.
    /// Providing a path opts in to NFLOG capture for local or remote routers.
    #[arg(long, env = "VNET_DECISION_AUDIT_DB")]
    decision_audit_db: Option<PathBuf>,
    /// NFLOG group used by the local decision audit reader (1-32).
    #[arg(long, env = "VNET_DECISION_AUDIT_GROUP", default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=32))]
    decision_audit_group: u16,
    /// Export privacy-limited decision events to the remote controller over mTLS.
    #[arg(long, env = "VNET_DECISION_AUDIT_EXPORT")]
    decision_audit_export: bool,
    /// Verify that no vNET remote lease gate is open before system sleep.
    #[arg(long, hide = true)]
    verify_suspend_fence: bool,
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
    /// Owner-only file containing the canonical local WireGuard private key.
    #[arg(long, env = "VNET_REMOTE_WIREGUARD_PRIVATE_KEY")]
    remote_wireguard_private_key: Option<PathBuf>,
    /// Local tunnel interface addresses, including host bits and prefix lengths.
    #[arg(long, env = "VNET_REMOTE_TUNNEL_ADDRESSES", value_delimiter = ',')]
    remote_tunnel_address: Vec<ipnet::IpNet>,
    /// Local WireGuard UDP listen port.
    #[arg(long, env = "VNET_REMOTE_LISTEN_PORT", value_parser = clap::value_parser!(u16).range(1..))]
    remote_listen_port: Option<u16>,
    /// Local WireGuard interface MTU in bytes (minimum 1280 for IPv6).
    #[arg(long, env = "VNET_REMOTE_TUNNEL_MTU", default_value_t = 1420)]
    remote_tunnel_mtu: u32,
    /// Durable watermark file inside a protected, agent-owned directory.
    #[arg(long, env = "VNET_REMOTE_ACCEPTED_STATE")]
    remote_accepted_state: Option<PathBuf>,
    /// Maximum duration of any remote grant, from 1 to 86400 seconds.
    #[arg(long, env = "VNET_REMOTE_MAX_LEASE_SECONDS", value_parser = clap::value_parser!(u32).range(1..=86400))]
    remote_max_lease_seconds: Option<u32>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(feature = "memguard")]
    memguard_runtime::initialize()?;
    if args.verify_suspend_fence {
        #[cfg(target_os = "linux")]
        return vnet_dataplane::verify_system_sleep_fenced()
            .context("cannot verify system sleep fence");
        #[cfg(not(target_os = "linux"))]
        bail!("system sleep fence inspection requires Linux networking support");
    }
    ensure_decision_audit_supported(args.decision_audit_db.is_some())?;
    if args.decision_audit_export && args.decision_audit_db.is_none() {
        bail!("decision event export requires --decision-audit-db");
    }
    let remote_values = [
        args.remote_controller_url.is_some(),
        args.remote_controller_id.is_some(),
        args.remote_node.is_some(),
        args.remote_network.is_some(),
        args.remote_ca_certificate.is_some(),
        args.remote_client_certificate.is_some(),
        args.remote_client_private_key.is_some(),
        args.remote_wireguard_private_key.is_some(),
        !args.remote_tunnel_address.is_empty(),
        args.remote_listen_port.is_some(),
        args.remote_accepted_state.is_some(),
        args.remote_max_lease_seconds.is_some(),
    ];
    if args.decision_audit_export && !remote_values.iter().any(|value| *value) {
        bail!("decision event export requires remote agent mode");
    }
    #[cfg(target_os = "linux")]
    if remote_values.iter().any(|value| *value) {
        if remote_values.iter().any(|value| !*value) {
            bail!(
                "remote mode requires controller URL/ID, node, network, CA, client certificate/key, WireGuard key, tunnel addresses, listen port, accepted state file and maximum lease"
            );
        }
        let remote_node = args.remote_node.unwrap();
        let decision_audit = args
            .decision_audit_db
            .as_ref()
            .map(|path| {
                Ok::<_, anyhow::Error>(DecisionAuditConfig {
                    store: vnet_decision_audit::DecisionStore::open(
                        path,
                        vnet_decision_audit::Retention::default(),
                    )?,
                    group: args.decision_audit_group,
                    host_id: remote_node.clone(),
                })
            })
            .transpose()?;
        let remote = RemoteAgent::new(RemoteAgentConfig {
            controller_url: args.remote_controller_url.unwrap(),
            controller_id: args.remote_controller_id.unwrap(),
            node: remote_node,
            network: args.remote_network.unwrap(),
            ca_certificate: args.remote_ca_certificate.unwrap(),
            client_certificate: args.remote_client_certificate.unwrap(),
            client_private_key: args.remote_client_private_key.unwrap(),
            wireguard_private_key: args.remote_wireguard_private_key.unwrap(),
            tunnel_addresses: args.remote_tunnel_address,
            listen_port: args.remote_listen_port.unwrap(),
            tunnel_mtu: args.remote_tunnel_mtu,
            accepted_state: args.remote_accepted_state.unwrap(),
            max_lease_seconds: args.remote_max_lease_seconds.unwrap(),
            decision_audit,
            decision_audit_export: args.decision_audit_export,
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
    let interval = Duration::from_millis(args.interval_ms);
    let agent = if let Some(path) = args.decision_audit_db {
        if args.once {
            bail!(
                "decision audit capture requires a running local agent and cannot be used with --once"
            );
        }
        let decisions = vnet_decision_audit::DecisionStore::open(
            path,
            vnet_decision_audit::Retention::default(),
        )?;
        Agent::with_decision_audit(
            store,
            interval,
            DecisionAuditConfig {
                store: decisions,
                group: args.decision_audit_group,
                host_id: "local".into(),
            },
        )?
    } else {
        Agent::new(store, interval)?
    };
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

fn ensure_decision_audit_supported(enabled: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    let _ = enabled;
    #[cfg(not(target_os = "linux"))]
    if enabled {
        bail!("decision audit capture requires Linux networking support");
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_audit_is_disabled_by_default() {
        let args = Args::try_parse_from(["vnet-agent"]).unwrap();
        assert!(args.decision_audit_db.is_none());
        assert_eq!(args.decision_audit_group, 1);
        ensure_decision_audit_supported(args.decision_audit_db.is_some()).unwrap();
    }

    #[test]
    fn providing_a_decision_database_is_the_opt_in() {
        let args = Args::try_parse_from(["vnet-agent", "--decision-audit-db", "decisions.sqlite"])
            .unwrap();
        assert_eq!(
            args.decision_audit_db,
            Some(PathBuf::from("decisions.sqlite"))
        );
        ensure_decision_audit_supported(args.decision_audit_db.is_some()).unwrap();
    }
}
