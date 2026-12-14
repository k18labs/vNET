use anyhow::{Context, Result};
use axum::{
    body::Body,
    extract::Request,
    middleware::{self, Next},
    response::Response,
};
use clap::Parser;
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::pem::PemObject,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
};
#[cfg(unix)]
use serde::Deserialize;
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::fs::OpenOptions;
use std::{
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use vnet_controller::Store;

#[cfg(feature = "memguard")]
mod memguard_runtime;

// A maximum-length token plus a Windows CRLF line ending.
const MAX_TOKEN_FILE_BYTES: u64 = 4098;
#[cfg(unix)]
const MAX_ADMIN_CREDENTIALS_FILE_BYTES: u64 = 64 * 1024;
#[cfg(unix)]
const MAX_ADMIN_CREDENTIALS: usize = 64;

#[derive(Parser)]
#[command(name = "vnetd", version, about = "Run the vNET local control plane")]
struct Args {
    #[arg(long, env = "VNET_DB", default_value = "vnet.db")]
    db: PathBuf,
    /// Operator group GID shared by CLI, daemon, and local helper publication locks.
    #[arg(long, env = "VNET_PUBLICATION_LOCK_GID")]
    publication_lock_gid: Option<u32>,
    /// Separate node identity and enrollment database (defaults beside --db).
    #[arg(long, env = "VNET_IDENTITY_DB")]
    identity_db: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: SocketAddr,
    /// PEM server certificate chain. Required with --tls-key and --client-ca.
    #[arg(long, env = "VNET_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    /// PEM private key for --tls-cert. Protect this file from other users.
    #[arg(long, env = "VNET_TLS_KEY")]
    tls_key: Option<PathBuf>,
    /// PEM CA certificates allowed to authenticate remote clients (mTLS).
    #[arg(long, env = "VNET_CLIENT_CA")]
    client_ca: Option<PathBuf>,
    /// File containing the management API bearer token.
    #[arg(long, env = "VNET_API_TOKEN_FILE")]
    api_token_file: PathBuf,
    /// Optional owner-only TOML file containing additional scoped admin credentials.
    #[arg(long, env = "VNET_ADMIN_CREDENTIALS_FILE")]
    admin_credentials_file: Option<PathBuf>,
    /// Stable controller ID. Enables remote agent routes when paired with --agent-lease-seconds.
    #[arg(long, env = "VNET_CONTROLLER_ID", requires = "agent_lease_seconds")]
    agent_controller_id: Option<String>,
    /// Explicit remote-agent lease length in seconds (maximum 86400).
    #[arg(
        long,
        env = "VNET_AGENT_LEASE_SECONDS",
        requires = "agent_controller_id"
    )]
    agent_lease_seconds: Option<u32>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(feature = "memguard")]
    memguard_runtime::initialize()?;

    let tls_paths = TlsPaths::from_options(
        args.listen,
        args.tls_cert.clone(),
        args.tls_key.clone(),
        args.client_ca.clone(),
    )?;
    let token = load_api_token(&args.api_token_file).with_context(|| {
        format!(
            "failed to load API token file `{}`",
            args.api_token_file.display()
        )
    })?;
    let additional_credentials = args
        .admin_credentials_file
        .as_deref()
        .map(load_admin_credentials)
        .transpose()
        .with_context(|| {
            format!(
                "failed to load scoped admin credentials from `{}`",
                args.admin_credentials_file
                    .as_deref()
                    .map_or_else(|| "<unset>".into(), |path| path.display().to_string())
            )
        })?
        .unwrap_or_default();
    let identity_db = args
        .identity_db
        .unwrap_or_else(|| args.db.with_extension("identity.db"));
    let store = Store::open(&args.db)?;
    let publication_lock = publication_lock(&args.db, args.publication_lock_gid)?;
    let identity = vnet_identity::IdentityStore::open(&identity_db).with_context(|| {
        format!(
            "failed to open identity database `{}`",
            identity_db.display()
        )
    })?;
    let tls = if let Some(paths) = tls_paths.as_ref() {
        Some(build_tls_config(paths)?)
    } else {
        None
    };
    let agent_config = match (args.agent_controller_id, args.agent_lease_seconds) {
        (Some(controller), Some(lease_seconds)) => {
            anyhow::ensure!(
                tls.is_some(),
                "remote agent routes require the mutual-TLS listener"
            );
            let config = vnet_api::agent::AgentApiConfig {
                controller: controller.clone(),
                lease_seconds,
            };
            anyhow::ensure!(
                config.validate().is_ok(),
                "invalid remote agent configuration"
            );
            let _guard = publication_lock
                .acquire()
                .context("failed to lock authority recovery")?;
            store.set_authority_controller(&controller)?;
            vnet_api::authority::recover_all(&store, &identity)
                .context("failed to recover remote-agent authority before serving")?;
            Some(config)
        }
        (None, None) => None,
        _ => anyhow::bail!(
            "--agent-controller-id and --agent-lease-seconds must be configured together"
        ),
    };
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    let agents_enabled = agent_config.is_some();
    let app = vnet_api::router_with_publication_lock_and_credentials(
        store,
        identity,
        token,
        publication_lock,
        agent_config,
        additional_credentials,
    )?;
    let app = if agents_enabled {
        app.layer(middleware::from_fn(attach_agent_certificate_fingerprint))
    } else {
        app
    };
    if let Some(tls) = tls {
        eprintln!(
            "vnetd API listening on https://{} (mutual TLS)",
            args.listen
        );
        axum_server::from_tcp(listener.into_std()?)?
            .acceptor(axum_server::tls_rustls::RustlsAcceptor::new(tls))
            .serve(app.into_make_service())
            .await?;
    } else {
        eprintln!(
            "vnetd API listening on http://{} (loopback only)",
            args.listen
        );
        axum::serve(listener, app).await?;
    }
    Ok(())
}

fn publication_lock_path(database: &Path) -> Result<PathBuf> {
    vnet_api::PublicationLock::database_path(database)
        .context("failed to resolve controller publication lock path")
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
    Ok(vnet_api::PublicationLock::new(publication_lock_path(
        database,
    )?))
}

async fn attach_agent_certificate_fingerprint(mut request: Request<Body>, next: Next) -> Response {
    if let Some(tls) = request.extensions().get::<Arc<axum_server::tls::TlsInfo>>()
        && let Some(leaf) = tls.peer_certificates.first()
    {
        let fingerprint = Sha256::digest(leaf)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        request
            .extensions_mut()
            .insert(vnet_api::agent::AgentCertificateFingerprint(fingerprint));
    }
    next.run(request).await
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TlsPaths {
    certificate: PathBuf,
    private_key: PathBuf,
    client_ca: PathBuf,
}

impl TlsPaths {
    fn from_options(
        listen: SocketAddr,
        certificate: Option<PathBuf>,
        private_key: Option<PathBuf>,
        client_ca: Option<PathBuf>,
    ) -> Result<Option<Self>> {
        match (certificate, private_key, client_ca) {
            (None, None, None) if listen.ip().is_loopback() => Ok(None),
            (Some(certificate), Some(private_key), Some(client_ca)) => Ok(Some(Self {
                certificate,
                private_key,
                client_ca,
            })),
            (None, None, None) => anyhow::bail!(
                "non-loopback vnetd requires --tls-cert, --tls-key, and --client-ca for mutual TLS"
            ),
            _ => anyhow::bail!(
                "TLS requires all of --tls-cert, --tls-key, and --client-ca; partial TLS configuration is rejected"
            ),
        }
    }
}

fn build_tls_config(paths: &TlsPaths) -> Result<axum_server::tls_rustls::RustlsConfig> {
    let certificate_file = File::open(&paths.certificate).with_context(|| {
        format!(
            "failed to open TLS certificate `{}`",
            paths.certificate.display()
        )
    })?;
    let certificates = CertificateDer::pem_reader_iter(std::io::BufReader::new(certificate_file))
        .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()?;
    anyhow::ensure!(
        !certificates.is_empty(),
        "TLS certificate file contains no certificates"
    );

    let key_file = open_secret_file(&paths.private_key, "TLS private key")?;
    let private_key: PrivateKeyDer<'static> =
        PrivateKeyDer::pem_reader_iter(std::io::BufReader::new(key_file))
            .next()
            .transpose()?
            .context("TLS private key file contains no supported private key")?;

    let ca_file = File::open(&paths.client_ca).with_context(|| {
        format!(
            "failed to open client CA file `{}`",
            paths.client_ca.display()
        )
    })?;
    let ca_certificates = CertificateDer::pem_reader_iter(std::io::BufReader::new(ca_file))
        .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()?;
    anyhow::ensure!(
        !ca_certificates.is_empty(),
        "client CA file contains no certificates"
    );
    let config = build_server_config(certificates, private_key, ca_certificates)?;
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(config))
}

fn build_server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    ca_certificates: Vec<CertificateDer<'static>>,
) -> Result<Arc<ServerConfig>> {
    anyhow::ensure!(
        !certificates.is_empty(),
        "TLS certificate file contains no certificates"
    );
    anyhow::ensure!(
        !ca_certificates.is_empty(),
        "client CA file contains no certificates"
    );
    let mut roots = RootCertStore::empty();
    for certificate in ca_certificates {
        roots
            .add(certificate)
            .context("client CA contains an invalid certificate")?;
    }

    // `build` requires a client certificate chaining to this operator-supplied CA.
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .context("failed to configure required client certificate verification")?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, private_key)
        .context("TLS certificate and private key do not form a valid server identity")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn load_api_token(path: &Path) -> Result<vnet_api::ApiToken> {
    let file = open_secret_file(path, "API token")?;
    let metadata = file.metadata()?;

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

fn open_secret_file(path: &Path, label: &str) -> Result<File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("failed to open {label} `{}`", path.display()))?;
        let metadata = file.metadata()?;
        anyhow::ensure!(metadata.is_file(), "{label} path is not a regular file");
        anyhow::ensure!(
            metadata.uid() == unsafe { libc::geteuid() },
            "{label} file must be owned by vnetd"
        );
        anyhow::ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "{label} file must not be accessible by group or other users"
        );
        file
    };

    #[cfg(not(unix))]
    let file = {
        let file = File::open(path)
            .with_context(|| format!("failed to open {label} `{}`", path.display()))?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "{label} path is not a regular file"
        );
        file
    };

    Ok(file)
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCredentialsDocument {
    credentials: Vec<AdminCredentialDocument>,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCredentialDocument {
    token: String,
    scopes: Vec<vnet_api::AdminScope>,
    #[serde(default)]
    network_write: Vec<String>,
}

fn load_admin_credentials(path: &Path) -> Result<Vec<vnet_api::AdminCredential>> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(not(unix))]
    anyhow::bail!("scoped admin credentials require Unix file ownership and mode checks");

    #[cfg(unix)]
    {
        let metadata = path.symlink_metadata()?;
        anyhow::ensure!(
            metadata.file_type().is_file(),
            "admin credentials path must be a regular file, not a symlink"
        );
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let effective_uid = unsafe { libc::geteuid() };
        anyhow::ensure!(
            metadata.uid() == effective_uid,
            "admin credentials file must be owned by vnetd"
        );
        anyhow::ensure!(
            owner_only_readable_mode(metadata.permissions().mode()),
            "admin credentials file must be readable only by its owner and not executable"
        );
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;

        let opened_metadata = file.metadata()?;
        anyhow::ensure!(
            opened_metadata.is_file() && opened_metadata.uid() == unsafe { libc::geteuid() },
            "admin credentials path is not a regular file"
        );
        anyhow::ensure!(
            owner_only_readable_mode(opened_metadata.permissions().mode()),
            "admin credentials file must be readable only by its owner and not executable"
        );
        anyhow::ensure!(
            opened_metadata.len() <= MAX_ADMIN_CREDENTIALS_FILE_BYTES,
            "admin credentials file is too large"
        );
        let mut bytes = Vec::with_capacity(opened_metadata.len() as usize);
        file.take(MAX_ADMIN_CREDENTIALS_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() as u64 <= MAX_ADMIN_CREDENTIALS_FILE_BYTES,
            "admin credentials file is too large"
        );
        let document: AdminCredentialsDocument = toml::from_str(
            std::str::from_utf8(&bytes).context("admin credentials file is not valid UTF-8")?,
        )
        .context("admin credentials file is not valid TOML")?;
        anyhow::ensure!(
            !document.credentials.is_empty() && document.credentials.len() <= MAX_ADMIN_CREDENTIALS,
            "admin credentials file must contain between 1 and {MAX_ADMIN_CREDENTIALS} credentials"
        );
        document
            .credentials
            .into_iter()
            .map(|credential| {
                if credential.network_write.is_empty() {
                    vnet_api::AdminCredential::new(credential.token, credential.scopes)
                } else {
                    vnet_api::AdminCredential::new_network_scoped(
                        credential.token,
                        credential.scopes,
                        credential.network_write,
                    )
                }
                .context("invalid scoped admin credential")
            })
            .collect()
    }
}

#[cfg(unix)]
fn owner_only_readable_mode(mode: u32) -> bool {
    mode & 0o7177 == 0 && mode & 0o400 != 0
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
    fn publication_lock_name_preserves_the_controller_database_filename() {
        let temp = token_file(b"");
        let path = temp.with_extension("db");
        fs::rename(temp, &path).unwrap();
        let mut expected = path.canonicalize().unwrap().into_os_string();
        expected.push(".publication.lock");
        assert_eq!(
            publication_lock_path(&path).unwrap(),
            PathBuf::from(expected)
        );
        fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn publication_lock_rejects_ambiguous_controller_database_hard_links() {
        let path = token_file(b"");
        let alias = path.with_extension("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(publication_lock_path(&path).is_err());
        assert!(publication_lock_path(&alias).is_err());
        fs::remove_file(alias).unwrap();
        fs::remove_file(path).unwrap();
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
    fn admin_credentials_file_loads_scoped_credentials() {
        let contents = br#"[[credentials]]
token = "read-token-0123456789abcdef0123456789"
scopes = ["read"]

[[credentials]]
token = "identity-token-0123456789abcdef012345"
scopes = ["identity_admin"]
"#;
        let path = token_file(contents);
        let result = load_admin_credentials(&path);
        fs::remove_file(&path).unwrap();

        assert_eq!(result.unwrap().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn admin_credentials_file_rejects_symlinks_and_group_readable_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let target = token_file(
            br#"[[credentials]]
token = "read-token-0123456789abcdef0123456789"
scopes = ["read"]
"#,
        );
        let link = target.with_extension("link");
        symlink(&target, &link).unwrap();
        let symlink_result = load_admin_credentials(&link);
        fs::remove_file(&link).unwrap();

        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        let permission_result = load_admin_credentials(&target);
        fs::remove_file(&target).unwrap();

        assert!(symlink_result.is_err());
        assert!(permission_result.is_err());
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

    #[test]
    fn loopback_keeps_http_as_the_default() {
        let paths =
            TlsPaths::from_options("127.0.0.1:8787".parse().unwrap(), None, None, None).unwrap();
        assert_eq!(paths, None);
    }

    #[test]
    fn remote_bind_requires_mutual_tls_configuration() {
        let result = TlsPaths::from_options("0.0.0.0:8787".parse().unwrap(), None, None, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("mutual TLS"));
    }

    #[test]
    fn partial_tls_configuration_is_rejected_even_on_loopback() {
        let result = TlsPaths::from_options(
            "127.0.0.1:8787".parse().unwrap(),
            Some("server.pem".into()),
            Some("key.pem".into()),
            None,
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("partial TLS"));
    }

    #[test]
    fn complete_tls_configuration_is_accepted_for_remote_bind() {
        let paths = TlsPaths::from_options(
            "0.0.0.0:8787".parse().unwrap(),
            Some("server.pem".into()),
            Some("key.pem".into()),
            Some("clients-ca.pem".into()),
        )
        .unwrap();
        assert_eq!(paths.unwrap().client_ca, PathBuf::from("clients-ca.pem"));
    }

    struct TestCertificates {
        server_config: Arc<ServerConfig>,
        roots: RootCertStore,
        client_certificate: CertificateDer<'static>,
        client_key: PrivateKeyDer<'static>,
        untrusted_certificate: CertificateDer<'static>,
        untrusted_key: PrivateKeyDer<'static>,
    }

    fn test_certificates() -> TestCertificates {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
            KeyUsagePurpose,
        };
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let server_key = KeyPair::generate().unwrap();
        let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_certificate = server_params.signed_by(&server_key, &ca_issuer).unwrap();

        let client_key_pair = KeyPair::generate().unwrap();
        let mut client_params = CertificateParams::default();
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_certificate = client_params
            .signed_by(&client_key_pair, &ca_issuer)
            .unwrap();

        let untrusted_key_pair = KeyPair::generate().unwrap();
        let mut untrusted_params = CertificateParams::default();
        untrusted_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let untrusted_certificate = untrusted_params.self_signed(&untrusted_key_pair).unwrap();

        let ca_der = ca_certificate.der().clone();
        let server_config = build_server_config(
            vec![server_certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            vec![ca_der.clone()],
        )
        .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        TestCertificates {
            server_config,
            roots,
            client_certificate: client_certificate.der().clone(),
            client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                client_key_pair.serialize_der(),
            )),
            untrusted_certificate: untrusted_certificate.der().clone(),
            untrusted_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                untrusted_key_pair.serialize_der(),
            )),
        }
    }

    async fn tls_handshake(certificates: &TestCertificates, include_client_cert: bool) -> bool {
        use rustls::pki_types::ServerName;
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let client_config = if include_client_cert {
            rustls::ClientConfig::builder()
                .with_root_certificates(certificates.roots.clone())
                .with_client_auth_cert(
                    vec![certificates.client_certificate.clone()],
                    certificates.client_key.clone_key(),
                )
                .unwrap()
        } else {
            rustls::ClientConfig::builder()
                .with_root_certificates(certificates.roots.clone())
                .with_no_client_auth()
        };
        let connector = TlsConnector::from(Arc::new(client_config));
        let acceptor = TlsAcceptor::from(Arc::clone(&certificates.server_config));
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = acceptor.accept(server_io);
        let client = connector.connect(ServerName::try_from("localhost").unwrap(), client_io);
        let (server_result, client_result) = tokio::join!(server, client);
        server_result.is_ok() && client_result.is_ok()
    }

    async fn tls_handshake_with_untrusted_client(certificates: &TestCertificates) -> bool {
        use rustls::pki_types::ServerName;
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(certificates.roots.clone())
            .with_client_auth_cert(
                vec![certificates.untrusted_certificate.clone()],
                certificates.untrusted_key.clone_key(),
            )
            .unwrap();
        let connector = TlsConnector::from(Arc::new(client_config));
        let acceptor = TlsAcceptor::from(Arc::clone(&certificates.server_config));
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = acceptor.accept(server_io);
        let client = connector.connect(ServerName::try_from("localhost").unwrap(), client_io);
        let (server_result, client_result) = tokio::join!(server, client);
        server_result.is_ok() && client_result.is_ok()
    }

    #[tokio::test]
    async fn mutual_tls_rejects_clients_without_or_outside_the_configured_trust_chain() {
        let certificates = test_certificates();
        assert!(!tls_handshake(&certificates, false).await);
        assert!(!tls_handshake_with_untrusted_client(&certificates).await);
        assert!(tls_handshake(&certificates, true).await);
    }
}
