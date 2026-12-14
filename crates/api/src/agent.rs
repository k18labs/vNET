//! Mutual-TLS authenticated remote-agent control routes.
//!
//! The daemon must derive [`AgentCertificateFingerprint`] from the verified TLS
//! peer certificate. Request headers are never used to establish agent identity.

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use vnet_controller::{AgentStatusReport, MAX_AUTHORITY_LEASE_SECONDS, Store, StoreError};
use vnet_identity::{AgentCredential, IdentityError, IdentityStore};

const MAX_AGENT_REQUEST_BYTES: usize = 8 * 1024;
const REQUEST_LIMIT_PER_MINUTE: u32 = 120;
const RATE_LIMIT_MAX_BUCKETS: usize = 4096;
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Identity set by the daemon after Rustls verifies the peer certificate.
/// The agent API accepts this only as a trusted request extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentCertificateFingerprint(pub String);

#[derive(Clone, Debug)]
pub struct AgentApiConfig {
    pub controller: String,
    pub lease_seconds: u32,
}

impl AgentApiConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.controller.is_empty()
            || self.controller.len() > 256
            || self.controller.chars().any(char::is_control)
        {
            return Err("controller identifier must be non-empty safe text up to 256 bytes");
        }
        if self.lease_seconds == 0 || self.lease_seconds > MAX_AUTHORITY_LEASE_SECONDS {
            return Err("agent lease duration is outside the supported range");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentPullRequest {
    pub network: String,
    /// A fresh 32-byte random challenge encoded as 64 lowercase hexadecimal characters.
    pub challenge: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPullResponse {
    pub controller: String,
    pub node: String,
    pub network: String,
    pub challenge: String,
    pub grant_id: i64,
    pub revision: i64,
    pub digest: String,
    pub duration_seconds: u32,
    pub payload: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentStatusRequest {
    pub network: String,
    pub grant_id: i64,
    pub report_sequence: i64,
    pub observed_revision: i64,
    pub applied_revision: Option<i64>,
    pub status: AgentReportStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentReportStatus {
    Pending,
    Applied,
    Degraded,
    Expired,
    Withdrawn,
}

impl AgentReportStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Degraded => "degraded",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentStatusResponse {
    pub accepted: bool,
}

#[derive(Clone)]
struct AgentState {
    store: Store,
    identity: IdentityStore,
    config: AgentApiConfig,
    limiter: AgentRateLimiter,
}

#[derive(Clone)]
struct AgentRateLimiter(Arc<Mutex<HashMap<String, RateBucket>>>);

struct RateBucket {
    started: Instant,
    used: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AgentRateLimitError {
    Limited,
    Capacity,
}

impl AgentRateLimiter {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(HashMap::new())))
    }

    fn check(&self, fingerprint: &str) -> Result<(), AgentRateLimitError> {
        let now = Instant::now();
        let mut buckets = self.0.lock().expect("agent rate limiter poisoned");
        buckets.retain(|_, bucket| now.saturating_duration_since(bucket.started) < RATE_WINDOW);
        if !buckets.contains_key(fingerprint) && buckets.len() >= RATE_LIMIT_MAX_BUCKETS {
            return Err(AgentRateLimitError::Capacity);
        }
        let bucket = buckets.entry(fingerprint.to_owned()).or_insert(RateBucket {
            started: now,
            used: 0,
        });
        if now.saturating_duration_since(bucket.started) >= RATE_WINDOW {
            bucket.started = now;
            bucket.used = 0;
        }
        if bucket.used >= REQUEST_LIMIT_PER_MINUTE {
            return Err(AgentRateLimitError::Limited);
        }
        bucket.used += 1;
        Ok(())
    }
}

/// Creates the agent-only router. Merge it outside the administrator bearer-token
/// middleware. Unknown, missing, revoked, or inactive certificates fail closed.
pub fn router(store: Store, identity: IdentityStore, config: AgentApiConfig) -> Router {
    let state = AgentState {
        store,
        identity,
        config,
        limiter: AgentRateLimiter::new(),
    };
    Router::new()
        .route("/v1/agent/pull", post(pull))
        .route("/v1/agent/status", post(report_status))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            authenticate_and_limit,
        ))
        .layer(DefaultBodyLimit::max(MAX_AGENT_REQUEST_BYTES))
        .with_state(state)
}

async fn authenticate_and_limit(
    State(state): State<AgentState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(fingerprint) = request
        .extensions()
        .get::<AgentCertificateFingerprint>()
        .cloned()
    else {
        return agent_error(StatusCode::UNAUTHORIZED, "agent_certificate_required");
    };
    if let Err(response) = credential_from_lookup(state.identity.agent_credential(&fingerprint.0)) {
        return response;
    }
    match state.limiter.check(&fingerprint.0) {
        Ok(()) => {}
        Err(AgentRateLimitError::Limited) => {
            return agent_error(StatusCode::TOO_MANY_REQUESTS, "agent_rate_limited");
        }
        Err(AgentRateLimitError::Capacity) => {
            return agent_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "agent_rate_limiter_capacity",
            );
        }
    }
    next.run(request).await
}

async fn pull(
    State(state): State<AgentState>,
    identity: Option<Extension<AgentCertificateFingerprint>>,
    Json(request): Json<AgentPullRequest>,
) -> Result<Json<AgentPullResponse>, Response> {
    if state.config.validate().is_err() {
        return Err(agent_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_control_unavailable",
        ));
    }
    let principal = resolve_principal(&state, identity)?;
    if request.network != principal.network {
        return Err(agent_error(StatusCode::FORBIDDEN, "agent_network_mismatch"));
    }
    if !valid_challenge(&request.challenge) {
        return Err(agent_error(
            StatusCode::BAD_REQUEST,
            "invalid_agent_challenge",
        ));
    }
    let now = unix_time_seconds()
        .map_err(|_| agent_error(StatusCode::SERVICE_UNAVAILABLE, "agent_control_unavailable"))?;
    let grant = state
        .store
        .issue_lease(
            &principal.identity,
            &principal.network,
            &request.challenge,
            state.config.lease_seconds,
            now,
        )
        .map_err(map_pull_store_error)?;
    if grant.snapshot.controller != state.config.controller {
        return Err(agent_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_control_unavailable",
        ));
    }
    let payload: Value = serde_json::from_str(&grant.snapshot.payload)
        .map_err(|_| agent_error(StatusCode::SERVICE_UNAVAILABLE, "agent_control_unavailable"))?;
    Ok(Json(AgentPullResponse {
        controller: grant.snapshot.controller,
        node: grant.snapshot.node,
        network: grant.snapshot.network,
        challenge: grant.challenge,
        grant_id: grant.grant_id,
        revision: grant.snapshot.revision,
        digest: grant.snapshot.digest,
        duration_seconds: grant.duration_seconds,
        payload,
    }))
}

async fn report_status(
    State(state): State<AgentState>,
    identity: Option<Extension<AgentCertificateFingerprint>>,
    Json(request): Json<AgentStatusRequest>,
) -> Result<Json<AgentStatusResponse>, Response> {
    let principal = resolve_principal(&state, identity)?;
    if request.network != principal.network {
        return Err(agent_error(StatusCode::FORBIDDEN, "agent_network_mismatch"));
    }
    if request.grant_id <= 0
        || request.report_sequence <= 0
        || request.observed_revision <= 0
        || request
            .applied_revision
            .is_some_and(|revision| revision <= 0 || revision > request.observed_revision)
        || matches!(request.status, AgentReportStatus::Applied)
            && request.applied_revision != Some(request.observed_revision)
    {
        return Err(agent_error(StatusCode::BAD_REQUEST, "invalid_agent_status"));
    }
    let received_at = unix_time_seconds()
        .map_err(|_| agent_error(StatusCode::SERVICE_UNAVAILABLE, "agent_control_unavailable"))?;
    let report = AgentStatusReport {
        controller: state.config.controller.clone(),
        node: principal.identity,
        network: principal.network,
        grant_id: request.grant_id,
        report_sequence: request.report_sequence,
        observed_revision: request.observed_revision,
        applied_revision: request.applied_revision,
        status: request.status.as_str().into(),
        received_at,
    };
    state
        .store
        .record_agent_status(&report, received_at)
        .map_err(|error| {
            if matches!(error, StoreError::StorageExhausted { .. }) {
                return agent_storage_exhausted();
            }
            eprintln!(
                "agent status rejected for {}/{}: {error}",
                report.node, report.network
            );
            agent_error(StatusCode::CONFLICT, "agent_status_rejected")
        })?;
    Ok(Json(AgentStatusResponse { accepted: true }))
}

fn resolve_principal(
    state: &AgentState,
    identity: Option<Extension<AgentCertificateFingerprint>>,
) -> Result<AgentCredential, Response> {
    let Some(Extension(fingerprint)) = identity else {
        return Err(agent_error(
            StatusCode::UNAUTHORIZED,
            "agent_certificate_required",
        ));
    };
    credential_from_lookup(state.identity.agent_credential(&fingerprint.0))
}

fn credential_from_lookup(
    credential: Result<Option<AgentCredential>, IdentityError>,
) -> Result<AgentCredential, Response> {
    match credential {
        Ok(Some(principal)) => Ok(principal),
        Err(IdentityError::StorageExhausted { .. }) => Err(agent_storage_exhausted()),
        Ok(None) | Err(_) => Err(agent_error(
            StatusCode::UNAUTHORIZED,
            "agent_certificate_unrecognized",
        )),
    }
}

fn map_pull_store_error(error: StoreError) -> Response {
    match error {
        StoreError::StorageExhausted { .. } => agent_storage_exhausted(),
        StoreError::NotFound(_) => agent_error(StatusCode::NOT_FOUND, "agent_assignment_not_found"),
        StoreError::Stored(message) if message.contains("dirty") => {
            agent_error(StatusCode::CONFLICT, "agent_authority_pending")
        }
        StoreError::Stored(message) if message.contains("challenge") => {
            agent_error(StatusCode::CONFLICT, "agent_challenge_reused")
        }
        StoreError::Sql(ref error)
            if error.to_string().contains(
                "authority_grants.node, authority_grants.network, authority_grants.challenge",
            ) =>
        {
            agent_error(StatusCode::CONFLICT, "agent_challenge_reused")
        }
        _ => agent_error(StatusCode::SERVICE_UNAVAILABLE, "agent_control_unavailable"),
    }
}

fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 64
        && challenge
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn unix_time_seconds() -> Result<i64, ()> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs();
    i64::try_from(seconds).map_err(|_| ())
}

fn agent_error(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        Json(serde_json::json!({"error":{"code":code,"message":"agent request was rejected"}})),
    )
        .into_response()
}

fn agent_storage_exhausted() -> Response {
    agent_error(StatusCode::INSUFFICIENT_STORAGE, "storage_exhausted")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use ipnet::IpNet;
    use tower::ServiceExt;

    const CERT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_CERT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const WG_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    const CONTROLLER: &str = "controller-a";

    fn configured_router() -> (Router, Store, IdentityStore) {
        configured_router_with_store(Store::in_memory().unwrap())
    }

    fn configured_router_with_store(store: Store) -> (Router, Store, IdentityStore) {
        store.set_authority_controller(CONTROLLER).unwrap();
        let generation = store.begin_authority_publication("node-a", "blue").unwrap();
        store
            .publish_authority(
                "node-a",
                "blue",
                generation,
                &serde_json::json!({"state":"present","node":"node-a"}),
            )
            .unwrap();
        let identity = IdentityStore::in_memory().unwrap();
        let enrollment = identity
            .issue_enrollment(
                "blue",
                "node-a",
                &["10.0.0.0/24".parse::<IpNet>().unwrap()],
                200,
            )
            .unwrap();
        identity.enroll(&enrollment.secret, WG_KEY, 100).unwrap();
        identity
            .provision_agent_credential("blue", "node-a", CERT)
            .unwrap();
        (
            router(
                store.clone(),
                identity.clone(),
                AgentApiConfig {
                    controller: CONTROLLER.into(),
                    lease_seconds: 60,
                },
            ),
            store,
            identity,
        )
    }

    fn request(method: &str, path: &str, body: &str, fingerprint: Option<&str>) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        if let Some(fingerprint) = fingerprint {
            request
                .extensions_mut()
                .insert(AgentCertificateFingerprint(fingerprint.into()));
        }
        request
    }

    async fn body(response: Response) -> Value {
        let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn assert_storage_exhausted(response: Response) {
        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(
            body(response).await,
            serde_json::json!({
                "error": {"code": "storage_exhausted", "message": "agent request was rejected"}
            })
        );
    }

    #[tokio::test]
    async fn storage_exhausted_on_agent_writes_uses_agent_envelope() {
        for (table, route) in [
            ("authority_grants", "/v1/agent/pull"),
            ("authority_status", "/v1/agent/status"),
        ] {
            let path = crate::tests::storage_test_path(table);
            let (app, store, _) = configured_router_with_store(Store::open(&path).unwrap());
            let grant = store
                .issue_lease("node-a", "blue", CERT, 60, unix_time_seconds().unwrap())
                .unwrap();
            let request_body = if table == "authority_grants" {
                serde_json::json!({"network":"blue", "challenge": OTHER_CERT})
            } else {
                serde_json::json!({
                    "network": "blue",
                    "grantId": grant.grant_id,
                    "reportSequence": 1,
                    "observedRevision": grant.snapshot.revision,
                    "appliedRevision": grant.snapshot.revision,
                    "status": "applied"
                })
            };
            crate::tests::exhaust_inserts(&path, table);
            let response = app
                .oneshot(request(
                    "POST",
                    route,
                    &request_body.to_string(),
                    Some(CERT),
                ))
                .await
                .unwrap();
            drop(store);
            std::fs::remove_file(path).unwrap();
            assert_storage_exhausted(response).await;
        }
    }

    #[tokio::test]
    async fn storage_exhausted_on_certificate_lookup_uses_agent_envelope() {
        let error = vnet_identity::IdentityError::StorageExhausted {
            limit_bytes: vnet_identity::MAX_IDENTITY_DATABASE_BYTES,
        };
        assert_storage_exhausted(credential_from_lookup(Err(error)).unwrap_err()).await;
    }

    #[tokio::test]
    async fn pull_requires_active_certificate_and_matching_network() {
        let (app, _, identity) = configured_router();
        let missing = app
            .clone()
            .oneshot(request("POST", "/v1/agent/pull", r#"{"network":"blue","challenge":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#, None))
            .await.unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let unknown = app.clone().oneshot(request("POST", "/v1/agent/pull", r#"{"network":"blue","challenge":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#, Some(OTHER_CERT))).await.unwrap();
        assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);

        let wrong_network = app.oneshot(request("POST", "/v1/agent/pull", r#"{"network":"green","challenge":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#, Some(CERT))).await.unwrap();
        assert_eq!(wrong_network.status(), StatusCode::FORBIDDEN);

        identity.revoke_agent_credential("blue", "node-a").unwrap();
        let revoked = router(Store::in_memory().unwrap(), identity, AgentApiConfig { controller: CONTROLLER.into(), lease_seconds: 60 })
            .oneshot(request("POST", "/v1/agent/pull", r#"{"network":"blue","challenge":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#, Some(CERT))).await.unwrap();
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn pull_response_binds_fresh_challenge_to_the_node_snapshot_and_rejects_replay() {
        let (app, _, _) = configured_router();
        let response = app.clone().oneshot(request("POST", "/v1/agent/pull", r#"{"network":"blue","challenge":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#, Some(CERT))).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = body(response).await;
        assert_eq!(value["controller"], CONTROLLER);
        assert_eq!(value["node"], "node-a");
        assert_eq!(value["network"], "blue");
        assert_eq!(
            value["challenge"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(value["grantId"], 1);
        assert_eq!(value["revision"], 1);
        assert_eq!(value["durationSeconds"], 60);
        assert_eq!(value["payload"]["state"], "present");

        let reused = app.oneshot(request("POST", "/v1/agent/pull", r#"{"network":"blue","challenge":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#, Some(CERT))).await.unwrap();
        assert_eq!(reused.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn status_identity_is_derived_from_certificate_and_replayed_sequence_is_rejected() {
        let (app, store, _) = configured_router();
        let grant = store
            .issue_lease(
                "node-a",
                "blue",
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                60,
                1_800_000_000,
            )
            .unwrap();
        let request_body = format!(
            r#"{{"network":"blue","grantId":{},"reportSequence":1,"observedRevision":{},"appliedRevision":{},"status":"applied"}}"#,
            grant.grant_id, grant.snapshot.revision, grant.snapshot.revision
        );
        let accepted = app
            .clone()
            .oneshot(request(
                "POST",
                "/v1/agent/status",
                &request_body,
                Some(CERT),
            ))
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK);
        assert_eq!(body(accepted).await["accepted"], true);
        assert_eq!(
            store
                .agent_status("node-a", "blue")
                .unwrap()
                .unwrap()
                .controller,
            CONTROLLER
        );
        let recorded_at = store
            .agent_status("node-a", "blue")
            .unwrap()
            .unwrap()
            .received_at;
        let server_now = unix_time_seconds().unwrap();
        assert!(recorded_at <= server_now);
        assert!(server_now - recorded_at <= 5);

        let replay = app
            .oneshot(request(
                "POST",
                "/v1/agent/status",
                &request_body,
                Some(CERT),
            ))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn status_rejects_foreign_grants_and_unscoped_identity_fields() {
        let (app, store, _) = configured_router();
        let other_generation = store.begin_authority_publication("node-b", "blue").unwrap();
        let other = store
            .publish_authority(
                "node-b",
                "blue",
                other_generation,
                &serde_json::json!({"state":"present"}),
            )
            .unwrap();
        let grant = store
            .issue_lease(
                "node-b",
                "blue",
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                60,
                1_800_000_000,
            )
            .unwrap();
        let body = format!(
            r#"{{"network":"blue","grantId":{},"reportSequence":1,"observedRevision":{},"appliedRevision":{},"status":"applied"}}"#,
            grant.grant_id, other.revision, other.revision
        );
        let response = app
            .clone()
            .oneshot(request("POST", "/v1/agent/status", &body, Some(CERT)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let with_identity = format!(
            r#"{{"network":"blue","node":"node-b","grantId":{},"reportSequence":1,"observedRevision":{},"appliedRevision":{},"status":"applied"}}"#,
            grant.grant_id, other.revision, other.revision
        );
        let malformed = app
            .oneshot(request(
                "POST",
                "/v1/agent/status",
                &with_identity,
                Some(CERT),
            ))
            .await
            .unwrap();
        assert_eq!(malformed.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
