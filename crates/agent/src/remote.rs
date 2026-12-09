//! mTLS client for controller-issued node authority and bounded dataplane leases.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rand::RngCore;
use reqwest::{Certificate, Client, Identity, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use vnet_core::{Endpoint, NetworkConfig};
use vnet_dataplane::RemoteNetworkWriter;

const MAX_LEASE_SECONDS: u32 = 24 * 60 * 60;

#[derive(Clone, Debug)]
pub struct RemoteAgentConfig {
    pub controller_url: String,
    pub controller_id: String,
    pub node: String,
    pub network: String,
    pub ca_certificate: PathBuf,
    pub client_certificate: PathBuf,
    pub client_private_key: PathBuf,
}

#[derive(Debug, Error)]
pub enum RemoteAgentError {
    #[error("invalid remote agent configuration: {0}")]
    Config(&'static str),
    #[error("remote controller request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("remote controller rejected the request with HTTP {0}")]
    Rejected(StatusCode),
    #[error("remote authority response is invalid: {0}")]
    Authority(String),
    #[error(transparent)]
    Dataplane(#[from] vnet_dataplane::DataplaneError),
    #[error("local clock is before the Unix epoch or outside the supported range")]
    Clock,
    #[error("report sequence space is exhausted")]
    SequenceExhausted,
}

#[derive(Debug)]
pub struct RemoteAgent {
    config: RemoteAgentConfig,
    client: Client,
    sequence: AtomicI64,
    applied: Mutex<Option<(i64, String)>>,
}

impl RemoteAgent {
    pub fn new(config: RemoteAgentConfig) -> Result<Self, RemoteAgentError> {
        validate_config_fields(&config)?;
        let ca = fs::read(&config.ca_certificate).map_err(|error| {
            RemoteAgentError::Config(if error.kind() == std::io::ErrorKind::NotFound {
                "CA certificate file is missing"
            } else {
                "CA certificate file cannot be read"
            })
        })?;
        let ca = Certificate::from_pem(&ca)
            .map_err(|_| RemoteAgentError::Config("CA certificate is not valid PEM"))?;
        let mut identity = fs::read(&config.client_certificate)
            .map_err(|_| RemoteAgentError::Config("client certificate file cannot be read"))?;
        identity.extend_from_slice(b"\n");
        identity.extend_from_slice(
            &fs::read(&config.client_private_key)
                .map_err(|_| RemoteAgentError::Config("client private key cannot be read"))?,
        );
        ensure_private_key_is_restricted(&config.client_private_key)?;
        let identity = Identity::from_pem(&identity).map_err(|_| {
            RemoteAgentError::Config("client certificate/key pair is not valid PEM")
        })?;
        let client = Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(15))
            .add_root_certificate(ca)
            .identity(identity)
            .build()?;
        let sequence = unix_millis()?;
        Ok(Self {
            config,
            client,
            sequence: AtomicI64::new(sequence),
            applied: Mutex::new(None),
        })
    }

    /// Pull, validate, stage policy under a closed gate, and report controller status.
    /// On a transient network failure an existing kernel TTL is left alone so it
    /// expires at its original deadline. Authentication and scope failures close it.
    pub async fn poll_once(&self) -> Result<(), RemoteAgentError> {
        let writer = self.writer()?;
        let challenge = fresh_challenge();
        let response = match self.pull(&challenge).await {
            Ok(response) => response,
            Err(error) => {
                let close = match &error {
                    RemoteAgentError::Rejected(status) => matches!(
                        *status,
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                    ),
                    RemoteAgentError::Http(error) => error.is_decode(),
                    _ => false,
                };
                if close {
                    writer.close()?;
                }
                return Err(error);
            }
        };
        if let Err(error) = self.validate_envelope(&response, &challenge) {
            writer.close()?;
            return Err(error);
        }
        let payload_digest = match digest_payload(&response.payload) {
            Ok(digest) => digest,
            Err(error) => {
                writer.close()?;
                return Err(error);
            }
        };
        if payload_digest != response.digest {
            writer.close()?;
            return Err(RemoteAgentError::Authority(
                "payload digest does not match the controller digest".into(),
            ));
        }
        if response.duration_seconds == 0 || response.duration_seconds > MAX_LEASE_SECONDS {
            writer.close()?;
            return Err(RemoteAgentError::Authority(
                "lease duration is outside the supported range".into(),
            ));
        }
        let payload: AuthorityPayload = match serde_json::from_value(response.payload.clone()) {
            Ok(payload) => payload,
            Err(error) => {
                writer.close()?;
                return Err(RemoteAgentError::Authority(format!(
                    "payload schema is invalid: {error}"
                )));
            }
        };
        let status = match payload {
            AuthorityPayload::Withdrawn {
                schema_version,
                endpoints,
            } => {
                if schema_version != 1 {
                    writer.close()?;
                    return Err(RemoteAgentError::Authority(
                        "unsupported schema version".into(),
                    ));
                }
                writer.close()?;
                match writer.remove_network(&endpoints) {
                    Ok(()) => {
                        *self.applied.lock().expect("remote revision mutex poisoned") = None;
                        (ReportStatus::Withdrawn, None)
                    }
                    Err(error) => {
                        writer.close()?;
                        self.report(&response, ReportStatus::Degraded, None).await?;
                        return Err(RemoteAgentError::Dataplane(error));
                    }
                }
            }
            AuthorityPayload::Present {
                schema_version,
                network_config,
                endpoints,
                removed_endpoints,
                local_node,
                peers,
            } => {
                if schema_version != 1
                    || network_config.network.name != self.config.network
                    || local_node.identity != self.config.node
                    || local_node.tunnel_public_key.is_empty()
                    || local_node.allowed_prefixes.is_empty()
                    || local_node
                        .endpoint
                        .is_some_and(|endpoint| endpoint.port() == 0)
                    || endpoints
                        .iter()
                        .any(|endpoint| endpoint.network != self.config.network)
                    || removed_endpoints
                        .iter()
                        .any(|endpoint| endpoint.network != self.config.network)
                    || peers.iter().any(|peer| {
                        peer.identity.is_empty()
                            || peer.tunnel_public_key.is_empty()
                            || peer.allowed_prefixes.is_empty()
                            || peer.endpoint.is_some_and(|endpoint| endpoint.port() == 0)
                    })
                {
                    writer.close()?;
                    return Err(RemoteAgentError::Authority(
                        "snapshot identity or network scope does not match this agent".into(),
                    ));
                }
                if let Err(error) = vnet_core::validate_config(&network_config) {
                    writer.close()?;
                    return Err(RemoteAgentError::Authority(format!(
                        "network configuration is invalid: {error}"
                    )));
                }
                let already_applied = self
                    .applied
                    .lock()
                    .expect("remote revision mutex poisoned")
                    .as_ref()
                    .is_some_and(|(revision, digest)| {
                        *revision == response.revision && digest == &response.digest
                    });
                let gate = match writer.inspect() {
                    Ok(gate) => gate,
                    Err(error) => {
                        writer.close()?;
                        return Err(RemoteAgentError::Dataplane(error));
                    }
                };
                let healthy_unchanged =
                    already_applied && gate.installed && !gate.open_ipv4 && !gate.open_ipv6;
                if !healthy_unchanged {
                    writer.close()?;
                    if let Err(error) = writer.reconcile_with_removals(
                        &network_config,
                        &endpoints,
                        &removed_endpoints,
                    ) {
                        writer.close()?;
                        self.report(&response, ReportStatus::Degraded, None).await?;
                        return Err(RemoteAgentError::Authority(format!(
                            "dataplane reconciliation failed: {error}"
                        )));
                    }
                    *self.applied.lock().expect("remote revision mutex poisoned") =
                        Some((response.revision, response.digest.clone()));
                }
                // The policy has been staged, but the WireGuard peer state in
                // this authority has not been applied by this agent version.
                // Keep the guard closed and report degraded until that operation
                // is available; never claim or grant full application.
                writer.close()?;
                (ReportStatus::Degraded, None)
            }
        };
        if matches!(status.0, ReportStatus::Degraded) {
            eprintln!(
                "vnet-agent has not applied the WireGuard overlay for {}/{}; forwarding remains closed",
                self.config.network, self.config.node
            );
        }
        self.report(&response, status.0, status.1).await
    }

    pub async fn run_until<F>(
        &self,
        interval: Duration,
        shutdown: F,
    ) -> Result<(), RemoteAgentError>
    where
        F: std::future::Future<Output = ()>,
    {
        if interval.is_zero() {
            return Err(RemoteAgentError::Config(
                "poll interval must be greater than zero",
            ));
        }
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                result = self.poll_once() => {
                    if let Err(error) = result {
                        eprintln!("vnet-agent remote poll failed: {error}");
                    }
                }
            }
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                _ = tokio::time::sleep(interval) => {}
            }
        }
    }

    fn writer(&self) -> Result<RemoteNetworkWriter<'_>, RemoteAgentError> {
        match RemoteNetworkWriter::acquire(
            &self.config.network,
            &self.config.controller_id,
            &self.config.node,
        ) {
            Ok(writer) => Ok(writer),
            Err(_) => Ok(RemoteNetworkWriter::claim(
                &self.config.network,
                &self.config.controller_id,
                &self.config.node,
            )?),
        }
    }

    async fn pull(&self, challenge: &str) -> Result<PullResponse, RemoteAgentError> {
        let response = self
            .client
            .post(format!(
                "{}/v1/agent/pull",
                self.config.controller_url.trim_end_matches('/')
            ))
            .json(&PullRequest {
                network: &self.config.network,
                challenge,
            })
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(RemoteAgentError::Rejected(response.status()));
        }
        Ok(response.json().await?)
    }

    async fn report(
        &self,
        response: &PullResponse,
        status: ReportStatus,
        applied_revision: Option<i64>,
    ) -> Result<(), RemoteAgentError> {
        let report_sequence = self.next_sequence()?;
        let response = self
            .client
            .post(format!(
                "{}/v1/agent/status",
                self.config.controller_url.trim_end_matches('/')
            ))
            .json(&StatusRequest {
                network: &self.config.network,
                grant_id: response.grant_id,
                report_sequence,
                observed_revision: response.revision,
                applied_revision,
                status,
            })
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(RemoteAgentError::Rejected(response.status()));
        }
        Ok(())
    }

    fn validate_envelope(
        &self,
        response: &PullResponse,
        challenge: &str,
    ) -> Result<(), RemoteAgentError> {
        if response.controller != self.config.controller_id
            || response.node != self.config.node
            || response.network != self.config.network
            || response.challenge != challenge
            || response.grant_id <= 0
            || response.revision <= 0
            || response.digest.len() != 64
            || !response
                .digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(RemoteAgentError::Authority(
                "controller response scope, challenge, grant, or digest is invalid".into(),
            ));
        }
        Ok(())
    }

    fn next_sequence(&self) -> Result<i64, RemoteAgentError> {
        let now = unix_millis()?;
        let mut current = self.sequence.load(Ordering::Relaxed);
        loop {
            let next = now.max(current.saturating_add(1));
            if next <= 0 {
                return Err(RemoteAgentError::SequenceExhausted);
            }
            match self.sequence.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(next),
                Err(observed) => current = observed,
            }
        }
    }
}

#[derive(Debug, Serialize)]
struct PullRequest<'a> {
    network: &'a str,
    challenge: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PullResponse {
    controller: String,
    node: String,
    network: String,
    challenge: String,
    grant_id: i64,
    revision: i64,
    digest: String,
    duration_seconds: u32,
    payload: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusRequest<'a> {
    network: &'a str,
    grant_id: i64,
    report_sequence: i64,
    observed_revision: i64,
    applied_revision: Option<i64>,
    status: ReportStatus,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum ReportStatus {
    Degraded,
    Withdrawn,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase", deny_unknown_fields)]
enum AuthorityPayload {
    Present {
        #[serde(rename = "schemaVersion")]
        schema_version: u32,
        #[serde(rename = "networkConfig")]
        network_config: Box<NetworkConfig>,
        endpoints: Vec<Endpoint>,
        #[serde(default, rename = "removedEndpoints")]
        removed_endpoints: Vec<Endpoint>,
        #[serde(rename = "localNode")]
        local_node: LocalNode,
        peers: Vec<Peer>,
    },
    Withdrawn {
        #[serde(rename = "schemaVersion")]
        schema_version: u32,
        #[serde(default)]
        endpoints: Vec<Endpoint>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalNode {
    identity: String,
    tunnel_public_key: String,
    endpoint: Option<std::net::SocketAddr>,
    allowed_prefixes: Vec<ipnet::IpNet>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Peer {
    identity: String,
    tunnel_public_key: String,
    endpoint: Option<std::net::SocketAddr>,
    allowed_prefixes: Vec<ipnet::IpNet>,
}

fn fresh_challenge() -> String {
    let mut bytes = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digest_payload(payload: &Value) -> Result<String, RemoteAgentError> {
    let encoded = serde_json::to_vec(payload).map_err(|error| {
        RemoteAgentError::Authority(format!("payload cannot be encoded: {error}"))
    })?;
    Ok(format!("{:x}", Sha256::digest(encoded)))
}

fn unix_millis() -> Result<i64, RemoteAgentError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RemoteAgentError::Clock)?
        .as_millis();
    i64::try_from(millis).map_err(|_| RemoteAgentError::Clock)
}

fn validate_config_fields(config: &RemoteAgentConfig) -> Result<(), RemoteAgentError> {
    if config.controller_id.trim().is_empty()
        || config.node.trim().is_empty()
        || config.network.trim().is_empty()
    {
        return Err(RemoteAgentError::Config(
            "controller ID, node, and network must be set",
        ));
    }
    let url = reqwest::Url::parse(&config.controller_url)
        .map_err(|_| RemoteAgentError::Config("controller URL is invalid"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(RemoteAgentError::Config(
            "controller URL must be an HTTPS origin or base path",
        ));
    }
    for path in [
        &config.ca_certificate,
        &config.client_certificate,
        &config.client_private_key,
    ] {
        if !Path::new(path).is_file() {
            return Err(RemoteAgentError::Config("TLS files must be regular files"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_private_key_is_restricted(path: &Path) -> Result<(), RemoteAgentError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)
        .map_err(|_| RemoteAgentError::Config("client private key metadata cannot be read"))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(RemoteAgentError::Config(
            "client private key permissions must exclude group and other users",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_key_is_restricted(_: &Path) -> Result<(), RemoteAgentError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_digest_matches_controller_json_encoding() {
        let payload = serde_json::json!({"state":"withdrawn","schemaVersion":1});
        let expected = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&payload).unwrap())
        );
        assert_eq!(digest_payload(&payload).unwrap(), expected);
    }

    #[test]
    fn parses_present_and_withdrawn_node_authorities() {
        let present = serde_json::json!({
            "schemaVersion": 1,
            "state": "present",
            "networkConfig": {
                "network": {"name":"blue","cidr":"10.0.0.0/16","default_policy":"deny","encryption":"wireguard"},
                "subnets": [{"name":"workloads","cidr":"10.0.1.0/24"}],
                "policies": [],
                "dns": null,
                "gateway": null
            },
            "endpoints": [],
            "localNode": {"identity":"node-a","tunnelPublicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","endpoint":null,"allowedPrefixes":["10.1.0.0/24"]},
            "peers": []
        });
        let parsed_present = serde_json::from_value::<AuthorityPayload>(present);
        assert!(
            matches!(parsed_present, Ok(AuthorityPayload::Present { .. })),
            "{parsed_present:?}"
        );
        let withdrawn = serde_json::json!({"schemaVersion":1,"state":"withdrawn"});
        assert!(matches!(
            serde_json::from_value::<AuthorityPayload>(withdrawn),
            Ok(AuthorityPayload::Withdrawn { .. })
        ));
    }

    #[test]
    fn requires_https_and_matching_tls_files() {
        let cfg = RemoteAgentConfig {
            controller_url: "http://localhost:8787".into(),
            controller_id: "controller-a".into(),
            node: "node-a".into(),
            network: "blue".into(),
            ca_certificate: "missing-ca.pem".into(),
            client_certificate: "missing-client.pem".into(),
            client_private_key: "missing-key.pem".into(),
        };
        assert!(matches!(
            validate_config_fields(&cfg),
            Err(RemoteAgentError::Config(_))
        ));
    }
}
