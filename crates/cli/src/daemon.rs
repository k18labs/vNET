use anyhow::Result;
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf};
use vnet_controller::Store;

#[derive(Parser)]
#[command(name = "vnetd", version, about = "Run the vNET local control plane")]
struct Args {
    #[arg(long, env = "VNET_DB", default_value = "vnet.db")]
    db: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: SocketAddr,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if !args.listen.ip().is_loopback() {
        anyhow::bail!(
            "v0.1 API may only bind to loopback; remote access requires authenticated TLS"
        );
    }
    let store = Store::open(args.db)?;
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    eprintln!(
        "vnetd API listening on http://{} (loopback only)",
        args.listen
    );
    axum::serve(listener, vnet_api::router(store)).await?;
    Ok(())
}
