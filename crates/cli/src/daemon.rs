use anyhow::{Context, Result};
use clap::Parser;
use std::{
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use vnet_controller::Store;

// A maximum-length token plus a Windows CRLF line ending.
const MAX_TOKEN_FILE_BYTES: u64 = 4098;

#[derive(Parser)]
#[command(name = "vnetd", version, about = "Run the vNET local control plane")]
struct Args {
    #[arg(long, env = "VNET_DB", default_value = "vnet.db")]
    db: PathBuf,
    /// Separate node identity and enrollment database (defaults beside --db).
    #[arg(long, env = "VNET_IDENTITY_DB")]
    identity_db: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: SocketAddr,
    /// File containing the management API bearer token.
    #[arg(long, env = "VNET_API_TOKEN_FILE")]
    api_token_file: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if !args.listen.ip().is_loopback() {
        anyhow::bail!(
            "v0.1 API may only bind to loopback; remote access requires authenticated TLS"
        );
    }
    let token = load_api_token(&args.api_token_file).with_context(|| {
        format!(
            "failed to load API token file `{}`",
            args.api_token_file.display()
        )
    })?;
    let identity_db = args
        .identity_db
        .unwrap_or_else(|| args.db.with_extension("identity.db"));
    let store = Store::open(&args.db)?;
    let identity = vnet_identity::IdentityStore::open(&identity_db).with_context(|| {
        format!(
            "failed to open identity database `{}`",
            identity_db.display()
        )
    })?;
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    eprintln!(
        "vnetd API listening on http://{} (loopback only)",
        args.listen
    );
    axum::serve(
        listener,
        vnet_api::router_with_identity(store, identity, token),
    )
    .await?;
    Ok(())
}

fn load_api_token(path: &Path) -> Result<vnet_api::ApiToken> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    anyhow::ensure!(metadata.is_file(), "API token path is not a regular file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        anyhow::ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "API token file must not be accessible by group or other users"
        );
    }

    anyhow::ensure!(
        metadata.len() <= MAX_TOKEN_FILE_BYTES,
        "API token file is too large"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_TOKEN_FILE_BYTES,
        "API token file is too large"
    );

    let contents = std::str::from_utf8(&bytes).context("API token file is not valid UTF-8")?;
    let token = contents
        .strip_suffix("\r\n")
        .or_else(|| contents.strip_suffix('\n'))
        .unwrap_or(contents);
    Ok(vnet_api::ApiToken::new(token)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn token_file(contents: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "vnetd-token-{}-{}",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn token_file_accepts_one_trailing_line_ending() {
        let path = token_file(format!("{TOKEN}\r\n").as_bytes());
        let result = load_api_token(&path);
        fs::remove_file(path).unwrap();

        assert!(result.is_ok());
    }

    #[test]
    fn token_file_rejects_short_tokens() {
        let path = token_file(b"too-short\n");
        let result = load_api_token(&path);
        fs::remove_file(path).unwrap();

        assert!(result.is_err());
    }

    #[test]
    fn token_file_rejects_oversized_input() {
        let path = token_file(&vec![b'x'; 4099]);
        let result = load_api_token(&path);
        fs::remove_file(path).unwrap();

        assert!(result.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn token_file_rejects_group_or_world_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = token_file(TOKEN.as_bytes());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let result = load_api_token(&path);
        fs::remove_file(path).unwrap();

        assert!(result.is_err());
    }
}
