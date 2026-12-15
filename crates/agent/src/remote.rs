//! mTLS client for controller-issued node authority and bounded dataplane leases.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicI64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::DecisionAuditConfig;
use rand::RngCore;
use reqwest::{Certificate, Client, Identity, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use vnet_core::{Endpoint, NetworkConfig};
use vnet_dataplane::RemoteNetworkWriter;

#[path = "authority.rs"]
mod authority;
use authority::{ProcessLifetime, Session, apply, restricted_file};

const MAX_LEASE_SECONDS: u32 = vnet_controller::MAX_AUTHORITY_LEASE_SECONDS;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct RemoteAgentConfig {
    pub controller_url: String,
    pub controller_id: String,
    pub node: String,
    pub network: String,
    pub ca_certificate: PathBuf,
    pub client_certificate: PathBuf,
    pub client_private_key: PathBuf,
    pub wireguard_private_key: PathBuf,
    pub tunnel_addresses: Vec<ipnet::IpNet>,
    pub listen_port: u16,
    pub tunnel_mtu: u32,
    pub accepted_state: PathBuf,
    pub max_lease_seconds: u32,
    /// Optional privacy-limited policy decision capture for this remote router.
    pub decision_audit: Option<DecisionAuditConfig>,
    /// Export captured decisions to the controller over the existing mTLS client.
    /// Requires decision capture and remains disabled by default.
    pub decision_audit_export: bool,
}

#[derive(Debug, Error)]
pub enum RemoteAgentError {
    #[error("invalid remote agent configuration: {0}")]
    Config(&'static str),
    #[error("remote controller request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("remote controller rejected the request with HTTP {0}: {1}")]
    Rejected(StatusCode, String),
    #[error("remote authority response is invalid: {0}")]
    Authority(String),
    #[error("protected file or overlay inspection failed: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    OverlayConfig(#[from] vnet_overlay::ConfigError),
    #[error("authority scope, revision or digest conflicts with durable state")]
    Conflict,
    #[error("invalid snapshot: {0}")]
    InvalidSnapshot(String),
    #[error("controller grant expired")]
    Expired,
    #[error(transparent)]
    Dataplane(#[from] vnet_dataplane::DataplaneError),
    #[error("local clock is before the Unix epoch or outside the supported range")]
    Clock,
    #[error("report sequence space is exhausted")]
    SequenceExhausted,
}

pub struct RemoteAgent {
    config: RemoteAgentConfig,
    client: Client,
    sequence: AtomicI64,
    state: tokio::sync::Mutex<PollState>,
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
        const MAX_TLS_KEY_BYTES: u64 = 64 * 1024;
        let mut key = Vec::new();
        restricted_file(&config.client_private_key, MAX_TLS_KEY_BYTES)?
            .take(MAX_TLS_KEY_BYTES + 1)
            .read_to_end(&mut key)?;
        if key.len() as u64 > MAX_TLS_KEY_BYTES {
            return Err(RemoteAgentError::Config(
                "TLS private key exceeds size limit",
            ));
        }
        identity.extend_from_slice(&key);
        let identity = Identity::from_pem(&identity).map_err(|_| {
            RemoteAgentError::Config("client certificate/key pair is not valid PEM")
        })?;
        let client = Client::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .add_root_certificate(ca)
            .identity(identity)
            .build()?;
        let sequence = unix_millis()?;
        Ok(Self {
            config,
            client,
            sequence: AtomicI64::new(sequence),
            state: tokio::sync::Mutex::new(PollState::default()),
        })
    }

    /// A single in-flight challenge owns this request clock and its one opportunity to arm.
    pub async fn poll_once(&self) -> Result<(), RemoteAgentError> {
        if self.config.decision_audit.is_some() {
            return Err(RemoteAgentError::Config(
                "remote decision capture requires a resident agent process",
            ));
        }
        self.poll_for(ProcessLifetime::OneShot).await
    }

    async fn poll_for(&self, lifetime: ProcessLifetime) -> Result<(), RemoteAgentError> {
        let mut state = self.state.lock().await;
        let writer = self.writer()?;
        self.poll(&mut state, &writer, self, lifetime).await
    }

    async fn poll(
        &self,
        state: &mut PollState,
        writer: &impl authority::RouterWriter,
        transport: &impl Transport,
        lifetime: ProcessLifetime,
    ) -> Result<(), RemoteAgentError> {
        let challenge = fresh_challenge();
        let started = RequestStart::now()?;
        let response = match transport.pull(&challenge).await {
            Ok(response) => response,
            Err(error) => {
                // Reporting a previously observed expiry is independent of the
                // failed pull and cannot touch the gate or renew the grant.
                if let Some(last) = &state.last_grant
                    && last.start.elapsed()? >= last.duration
                {
                    transport
                        .report(
                            &last.receipt,
                            ReportStatus::Expired,
                            state.session.applied_revision,
                        )
                        .await?;
                    state.last_grant = None;
                }
                return Err(error);
            }
        };
        self.validate_envelope(&response, &challenge)?;
        if response.duration_seconds == 0
            || response.duration_seconds > MAX_LEASE_SECONDS
            || digest_payload(&response.payload)? != response.digest
        {
            return Err(RemoteAgentError::Authority(
                "invalid grant duration or payload digest".into(),
            ));
        }
        let duration = Duration::from_secs(
            response
                .duration_seconds
                .min(self.config.max_lease_seconds)
                .into(),
        );
        if started.elapsed()? >= duration {
            return Err(RemoteAgentError::Expired);
        }
        let receipt = Receipt {
            grant_id: response.grant_id,
            revision: response.revision,
        };
        let result = apply(
            &self.config,
            &mut state.session,
            &response,
            writer,
            lifetime,
            || started.elapsed(),
        );
        let status = match &result {
            Ok(status) => *status,
            Err(RemoteAgentError::Expired) => ReportStatus::Expired,
            Err(RemoteAgentError::Conflict | RemoteAgentError::InvalidSnapshot(_)) => {
                return result.map(|_| ());
            }
            Err(_) => ReportStatus::Degraded,
        };
        state.last_grant = if Self::grant_remains_armed(&result) {
            Some(LastGrant {
                start: started,
                duration,
                receipt,
            })
        } else {
            None
        };
        // The status channel has no access to the writer or a lease deadline.
        transport
            .report(&receipt, status, state.session.applied_revision)
            .await?;
        result.map(|_| ())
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
        if self.config.decision_audit_export && self.config.decision_audit.is_none() {
            return Err(RemoteAgentError::Config(
                "decision event export requires decision audit capture",
            ));
        }
        #[cfg(target_os = "linux")]
        let (export_shutdown, export_task) = if self.config.decision_audit_export {
            let audit = self
                .config
                .decision_audit
                .as_ref()
                .expect("validated above");
            let exporter = super::decision_export::DecisionExporter::new(
                self.client.clone(),
                self.config.controller_url.clone(),
                &self.config.controller_id,
                self.config.node.clone(),
                self.config.network.clone(),
                audit.store.clone(),
            );
            let (sender, receiver) = tokio::sync::watch::channel(false);
            let task = tokio::spawn(async move { exporter.run_until_shutdown(receiver).await });
            (Some(sender), Some(task))
        } else {
            (None, None)
        };
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                result = self.poll_for(ProcessLifetime::Resident) => {
                    if let Err(error) = result {
                        eprintln!("vnet-agent remote poll failed: {error}");
                    }
                }
            }
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                _ = tokio::time::sleep(interval) => {}
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(sender) = export_shutdown {
            let _ = sender.send(true);
            if let Some(task) = export_task {
                let _ = task.await;
            }
        }
        self.close_gate_on_shutdown().await
    }

    async fn close_gate_on_shutdown(&self) -> Result<(), RemoteAgentError> {
        // The select has dropped any cancelled poll. Take the agent state lock
        // before the network lock, in the same order as poll_for.
        let mut state = self.state.lock().await;
        let cleanup = if let Some(writer) = RemoteNetworkWriter::existing_for_close(
            &self.config.network,
            &self.config.controller_id,
            &self.config.node,
        )? {
            authority::close_and_shutdown_capture(&mut state.session, &writer)
        } else {
            authority::stop_capture_only(&mut state.session);
            Ok(())
        };
        // Collector teardown can wait for buffered audit writes. The network
        // writer has been released before joining that optional worker.
        authority::join_capture_shutdown(&mut state.session);
        cleanup?;
        Ok(())
    }

    fn writer(&self) -> Result<RemoteNetworkWriter<'_>, RemoteAgentError> {
        Ok(RemoteNetworkWriter::for_poll(
            &self.config.network,
            &self.config.controller_id,
            &self.config.node,
        )?)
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

    fn grant_remains_armed(result: &Result<ReportStatus, RemoteAgentError>) -> bool {
        matches!(result, Ok(ReportStatus::Applied | ReportStatus::Degraded))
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

#[derive(Default)]
struct PollState {
    session: Session,
    last_grant: Option<LastGrant>,
}
#[derive(Debug)]
struct LastGrant {
    start: RequestStart,
    duration: Duration,
    receipt: Receipt,
}
#[derive(Debug, Clone, Copy)]
struct Receipt {
    grant_id: i64,
    revision: i64,
}

#[derive(Debug)]
struct RequestStart {
    monotonic: Instant,
    boot: Duration,
}
impl RequestStart {
    fn now() -> Result<Self, RemoteAgentError> {
        Ok(Self {
            monotonic: Instant::now(),
            boot: boot_time()?,
        })
    }
    fn elapsed(&self) -> Result<Duration, RemoteAgentError> {
        let elapsed = boot_time()?
            .checked_sub(self.boot)
            .ok_or(RemoteAgentError::Clock)?;
        Ok(self.monotonic.elapsed().max(elapsed))
    }
}
fn boot_time() -> Result<Duration, RemoteAgentError> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_BOOTTIME also counts time spent in system suspend.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } != 0 {
        return Err(RemoteAgentError::Clock);
    }
    Ok(Duration::new(
        time.tv_sec
            .try_into()
            .map_err(|_| RemoteAgentError::Clock)?,
        time.tv_nsec
            .try_into()
            .map_err(|_| RemoteAgentError::Clock)?,
    ))
}

trait Transport {
    async fn pull(&self, challenge: &str) -> Result<PullResponse, RemoteAgentError>;
    async fn report(
        &self,
        receipt: &Receipt,
        status: ReportStatus,
        applied: Option<i64>,
    ) -> Result<(), RemoteAgentError>;
}
impl Transport for RemoteAgent {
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
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            let detail = body.chars().take(512).collect::<String>();
            return Err(RemoteAgentError::Authority(format!(
                "controller rejected pull with {status}: {detail}"
            )));
        }
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
                return Err(RemoteAgentError::Authority(
                    "pull response exceeds size limit".into(),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|e| RemoteAgentError::Authority(e.to_string()))
    }

    async fn report(
        &self,
        response: &Receipt,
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
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(RemoteAgentError::Rejected(
                status,
                body.chars().take(512).collect(),
            ));
        }
        Ok(())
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum ReportStatus {
    Applied,
    Expired,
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
        #[serde(default, rename = "policyEndpoints")]
        policy_endpoints: Option<Box<[Endpoint]>>,
        #[serde(default, rename = "removedEndpoints")]
        removed_endpoints: Vec<Endpoint>,
        #[serde(rename = "localNode")]
        local_node: LocalNode,
        peers: Vec<Peer>,
        #[serde(default, rename = "directPeers")]
        direct_peers: Vec<DirectPeer>,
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

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Peer {
    identity: String,
    tunnel_public_key: String,
    endpoint: Option<std::net::SocketAddr>,
    allowed_prefixes: Vec<ipnet::IpNet>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DirectPeer {
    network: String,
    cidr: ipnet::IpNet,
    subnets: Vec<vnet_core::SubnetSpec>,
    policies: Vec<vnet_core::PeeringPolicySpec>,
    #[serde(default)]
    endpoints: Vec<vnet_core::PeeringEndpointSpec>,
    nodes: Vec<Peer>,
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
    if config.tunnel_addresses.is_empty()
        || config.listen_port == 0
        || !(1..=MAX_LEASE_SECONDS).contains(&config.max_lease_seconds)
    {
        return Err(RemoteAgentError::Config(
            "explicit tunnel addresses, listen port and bounded maximum lease are required",
        ));
    }
    if !(1280..=65535).contains(&config.tunnel_mtu) {
        return Err(RemoteAgentError::Config(
            "WireGuard MTU must be between 1280 and 65535 bytes",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn degraded_success_retains_the_armed_grant_for_expiry_reporting() {
        assert!(RemoteAgent::grant_remains_armed(&Ok(ReportStatus::Applied)));
        assert!(RemoteAgent::grant_remains_armed(&Ok(
            ReportStatus::Degraded
        )));
        assert!(!RemoteAgent::grant_remains_armed(&Ok(
            ReportStatus::Expired
        )));
        assert!(!RemoteAgent::grant_remains_armed(&Err(
            RemoteAgentError::Authority("policy failed".into())
        )));
    }

    #[tokio::test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    async fn remote_shutdown_before_poll_closes_gate() {
        assert_remote_shutdown_closes_gate(true).await;
    }

    #[tokio::test]
    #[ignore = "requires root, iproute2, and nftables with timed verdict-map support"]
    async fn remote_shutdown_between_polls_closes_gate() {
        assert_remote_shutdown_closes_gate(false).await;
    }

    async fn assert_remote_shutdown_closes_gate(stop_immediately: bool) {
        use std::{cell::Cell, future::poll_fn, process::Command, task::Poll};
        use vnet_dataplane::router_namespace_name;

        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = Command::new("ip").args(["netns", "del", &self.0]).output();
                let _ = fs::remove_file(format!(
                    "/var/lib/vnet-agent/remote-routers/{}.json",
                    self.0
                ));
            }
        }

        let agent = RemoteAgent {
            config: RemoteAgentConfig {
                // Reject the request locally so the loop reaches its interval
                // sleep in the first poll of the future.
                controller_url: "https://[".into(),
                controller_id: "controller".into(),
                node: "node".into(),
                network: format!("vnet-remote-shutdown-{}", fresh_challenge()),
                ca_certificate: PathBuf::new(),
                client_certificate: PathBuf::new(),
                client_private_key: PathBuf::new(),
                wireguard_private_key: PathBuf::new(),
                tunnel_addresses: vec![],
                listen_port: 51820,
                tunnel_mtu: 1420,
                accepted_state: PathBuf::new(),
                max_lease_seconds: 60,
                decision_audit: None,
                decision_audit_export: false,
            },
            client: Client::new(),
            sequence: AtomicI64::new(0),
            state: Default::default(),
        };
        let network = &agent.config.network;
        let _cleanup = Cleanup(router_namespace_name(network));
        let writer = RemoteNetworkWriter::claim(network, "controller", "node").unwrap();
        writer.arm(Duration::from_secs(60)).unwrap();
        let gate = writer.inspect().unwrap();
        assert!(gate.open_ipv4 && gate.open_ipv6);
        drop(writer);

        let stop = Cell::new(stop_immediately);
        let shutdown = poll_fn(|_| {
            if stop.get() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let run = agent.run_until(Duration::from_secs(60), shutdown);
        tokio::pin!(run);
        if !stop_immediately {
            poll_fn(|cx| {
                assert!(run.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            stop.set(true);
        }
        run.await.unwrap();

        let writer = RemoteNetworkWriter::acquire(network, "controller", "node").unwrap();
        let gate = writer.inspect().unwrap();
        assert!(gate.installed && !gate.open_ipv4 && !gate.open_ipv6);
    }

    #[test]
    fn rejects_symlink_even_when_its_private_key_target_is_restricted() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(fresh_challenge());
        fs::create_dir(&dir).unwrap();
        let key = dir.join("key");
        fs::write(&key, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link");
        symlink(&key, &link).unwrap();
        let result = authority::private_key(&link);
        fs::remove_dir_all(&dir).unwrap();
        assert!(result.is_err(), "a symlink cannot select a private key");
    }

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
            wireguard_private_key: "wg.key".into(),
            tunnel_addresses: vec![],
            listen_port: 51820,
            tunnel_mtu: 1420,
            accepted_state: "state".into(),
            max_lease_seconds: 60,
            decision_audit: None,
            decision_audit_export: false,
        };
        assert!(matches!(
            validate_config_fields(&cfg),
            Err(RemoteAgentError::Config(_))
        ));
    }

    #[test]
    fn rejects_remote_wireguard_mtu_below_ipv6_minimum() {
        let cfg = RemoteAgentConfig {
            controller_url: "https://controller.example".into(),
            controller_id: "controller-a".into(),
            node: "node-a".into(),
            network: "blue".into(),
            ca_certificate: "missing-ca.pem".into(),
            client_certificate: "missing-client.pem".into(),
            client_private_key: "missing-key.pem".into(),
            wireguard_private_key: "wg.key".into(),
            tunnel_addresses: vec!["172.20.0.1/32".parse().unwrap()],
            listen_port: 51820,
            tunnel_mtu: 1279,
            accepted_state: "state".into(),
            max_lease_seconds: 60,
            decision_audit: None,
            decision_audit_export: false,
        };
        assert!(matches!(
            validate_config_fields(&cfg),
            Err(RemoteAgentError::Config(
                "WireGuard MTU must be between 1280 and 65535 bytes"
            ))
        ));
    }
}

#[cfg(test)]
#[path = "authority_tests.rs"]
mod authority_tests;
