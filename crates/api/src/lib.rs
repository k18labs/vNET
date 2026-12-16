//! Authenticated, local-only versioned management API.

pub mod agent;
pub mod authority;
mod publication_lock;
pub use publication_lock::{PublicationGuard, PublicationLock};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{DefaultBodyLimit, Extension, Path, Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use vnet_controller::{IdentityAuditContext, IdentityAuditOperation, Store, StoreError};
use vnet_identity::{IdentityError, IdentityStore};

/// Maximum accepted request body for management API routes.
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Missing `If-Match` on a mutation of an existing network.
pub const PRECONDITION_REQUIRED: StatusCode = StatusCode::PRECONDITION_REQUIRED;
/// `If-Match` names a revision that is no longer current.
pub const PRECONDITION_FAILED: StatusCode = StatusCode::PRECONDITION_FAILED;

static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
static X_OPERATION_ID: HeaderName = HeaderName::from_static("x-vnet-operation-id");
static X_PEER_ETAG: HeaderName = HeaderName::from_static("x-vnet-peer-etag");
static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

const MIN_TOKEN_BYTES: usize = 32;
const MAX_TOKEN_BYTES: usize = 4096;
pub const MUTATION_LIMIT_PER_MINUTE: u32 = 120;
pub const ENROLLMENT_LIMIT_PER_MINUTE: u32 = 10;
const IDEMPOTENCY_RETENTION: Duration = Duration::from_secs(5 * 60);
const IDEMPOTENCY_MAX_ENTRIES: usize = 1024;
const RATE_LIMIT_MAX_BUCKETS: usize = 4096;

#[derive(Clone, Copy)]
struct AuditEventId(i64);

fn audit_identity(
    store: &Store,
    event: AuditEventId,
    operation: IdentityAuditOperation,
    network: Option<&str>,
    identity: Option<&str>,
) -> Result<(), ApiError> {
    store.record_identity_audit_context(
        event.0,
        &IdentityAuditContext {
            operation,
            network: network.map(str::to_owned),
            identity: identity.map(str::to_owned),
        },
    )?;
    Ok(())
}

fn validate_audit_identity(identity: &str) -> Result<(), ApiError> {
    if identity.is_empty()
        || identity.len() > 512
        || !identity.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(IdentityError::InvalidValue.into());
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct IdempotencyKey {
    bearer_fingerprint: [u8; 32],
    key: String,
}

#[derive(Clone)]
struct CachedMutation {
    request_fingerprint: [u8; 32],
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    expires_at: Instant,
}

#[derive(Clone, Default)]
struct IdempotencyCache(Arc<Mutex<HashMap<IdempotencyKey, CachedMutation>>>);

#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    mutation_limit: u32,
    enrollment_limit: u32,
    window: Duration,
}

impl RateLimitConfig {
    pub fn new(
        mutation_limit: u32,
        enrollment_limit: u32,
        window: Duration,
    ) -> Result<Self, RateLimitConfigError> {
        if mutation_limit == 0 || enrollment_limit == 0 || window.is_zero() {
            return Err(RateLimitConfigError);
        }
        Ok(Self {
            mutation_limit,
            enrollment_limit,
            window,
        })
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            mutation_limit: MUTATION_LIMIT_PER_MINUTE,
            enrollment_limit: ENROLLMENT_LIMIT_PER_MINUTE,
            window: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitConfigError;

impl fmt::Display for RateLimitConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rate limits and window must be non-zero")
    }
}

impl std::error::Error for RateLimitConfigError {}

#[derive(Clone)]
struct RateLimiter(Arc<Mutex<RateLimitState>>);

struct RateLimitState {
    config: RateLimitConfig,
    buckets: HashMap<RateLimitKey, Bucket>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RateLimitKey {
    principal: [u8; 32],
    class: LimitClass,
}

struct Bucket {
    started: Instant,
    used: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum LimitClass {
    Mutation,
    Enrollment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RateLimitError {
    Limited(u64),
    Capacity,
}

impl RateLimiter {
    fn new(config: RateLimitConfig) -> Self {
        Self(Arc::new(Mutex::new(RateLimitState {
            config,
            buckets: HashMap::new(),
        })))
    }

    fn check(&self, principal: [u8; 32], class: LimitClass) -> Result<(), RateLimitError> {
        let mut state = self.0.lock().expect("rate limiter mutex poisoned");
        let now = Instant::now();
        let config = state.config;
        state
            .buckets
            .retain(|_, bucket| now.saturating_duration_since(bucket.started) < config.window);
        let key = RateLimitKey { principal, class };
        if !state.buckets.contains_key(&key) && state.buckets.len() >= RATE_LIMIT_MAX_BUCKETS {
            return Err(RateLimitError::Capacity);
        }
        let limit = match class {
            LimitClass::Mutation => config.mutation_limit,
            LimitClass::Enrollment => config.enrollment_limit,
        };
        let bucket = state.buckets.entry(key).or_insert(Bucket {
            started: now,
            used: 0,
        });
        let elapsed = now.saturating_duration_since(bucket.started);
        if elapsed >= config.window {
            bucket.started = now;
            bucket.used = 0;
        }
        if bucket.used >= limit {
            let remaining = config
                .window
                .saturating_sub(now.saturating_duration_since(bucket.started));
            let retry_after = remaining
                .as_secs()
                .saturating_add(u64::from(remaining.subsec_nanos() != 0))
                .max(1);
            return Err(RateLimitError::Limited(retry_after));
        }
        bucket.used += 1;
        Ok(())
    }
}

#[derive(Clone)]
struct AccessState {
    store: Store,
    token: ApiToken,
    additional_credentials: Arc<[AdminCredential]>,
    limiter: RateLimiter,
    idempotency: IdempotencyCache,
    idempotency_gate: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Clone)]
pub struct ApiToken {
    bearer: Arc<[u8]>,
}

impl ApiToken {
    pub fn new(value: impl AsRef<str>) -> Result<Self, TokenError> {
        let value = value.as_ref().as_bytes();
        if !(MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&value.len()) {
            return Err(TokenError::InvalidLength);
        }
        if !value.iter().all(u8::is_ascii_graphic) {
            return Err(TokenError::InvalidCharacter);
        }

        let mut bearer = Vec::with_capacity("Bearer ".len() + value.len());
        bearer.extend_from_slice(b"Bearer ");
        bearer.extend_from_slice(value);
        Ok(Self {
            bearer: bearer.into(),
        })
    }

    fn authorizes(&self, supplied: &[u8]) -> bool {
        supplied.len() == self.bearer.len() && bool::from(supplied.ct_eq(self.bearer.as_ref()))
    }

    fn same_token(&self, other: &Self) -> bool {
        self.bearer.len() == other.bearer.len()
            && bool::from(self.bearer.ct_eq(other.bearer.as_ref()))
    }
}

/// Coarse permissions granted to an additional management API credential.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AdminScope {
    Read,
    NetworkWrite,
    IdentityAdmin,
}

/// An additional bearer credential with a deliberately limited set of scopes.
#[derive(Clone)]
pub struct AdminCredential {
    token: ApiToken,
    scopes: BTreeSet<AdminScope>,
    network_writes: BTreeSet<String>,
}

impl AdminCredential {
    pub fn new(
        token: impl AsRef<str>,
        scopes: impl IntoIterator<Item = AdminScope>,
    ) -> Result<Self, AdminCredentialError> {
        let scopes: Vec<_> = scopes.into_iter().collect();
        if scopes.is_empty() {
            return Err(AdminCredentialError::EmptyScopes);
        }
        let scope_count = scopes.len();
        let scopes: BTreeSet<_> = scopes.into_iter().collect();
        if scopes.len() != scope_count {
            return Err(AdminCredentialError::DuplicateScope);
        }
        Ok(Self {
            token: ApiToken::new(token).map_err(AdminCredentialError::InvalidToken)?,
            scopes,
            network_writes: BTreeSet::new(),
        })
    }

    /// Creates an administrator credential whose network writes are restricted
    /// to the supplied network names. `NetworkWrite` in `scopes` remains the
    /// explicit global permission and cannot be combined with this method.
    pub fn new_network_scoped(
        token: impl AsRef<str>,
        scopes: impl IntoIterator<Item = AdminScope>,
        networks: impl IntoIterator<Item = String>,
    ) -> Result<Self, AdminCredentialError> {
        let scopes = scopes.into_iter().collect::<Vec<_>>();
        let mut credential = if scopes.is_empty() {
            Self {
                token: ApiToken::new(token).map_err(AdminCredentialError::InvalidToken)?,
                scopes: BTreeSet::new(),
                network_writes: BTreeSet::new(),
            }
        } else {
            Self::new(token, scopes)?
        };
        if credential.scopes.contains(&AdminScope::NetworkWrite) {
            return Err(AdminCredentialError::NetworkScopeConflict);
        }
        let mut network_writes = BTreeSet::new();
        for network in networks {
            vnet_core::validate_name(&network)
                .map_err(|_| AdminCredentialError::InvalidNetworkName(network.clone()))?;
            if !network_writes.insert(network.clone()) {
                return Err(AdminCredentialError::DuplicateNetwork(network));
            }
        }
        if network_writes.is_empty() {
            return Err(AdminCredentialError::EmptyNetworkScope);
        }
        credential.network_writes = network_writes;
        Ok(credential)
    }

    fn allows(&self, scope: AdminScope) -> bool {
        self.scopes.contains(&scope)
    }

    fn allows_network_write(&self, networks: &[String]) -> bool {
        self.allows(AdminScope::NetworkWrite)
            || (!networks.is_empty()
                && networks
                    .iter()
                    .all(|network| self.network_writes.contains(network)))
    }
}

#[derive(Debug)]
pub enum AdminCredentialError {
    InvalidToken(TokenError),
    EmptyScopes,
    DuplicateScope,
    EmptyNetworkScope,
    NetworkScopeConflict,
    InvalidNetworkName(String),
    DuplicateNetwork(String),
    DuplicateToken,
}

impl fmt::Display for AdminCredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToken(error) => write!(f, "invalid admin credential token: {error}"),
            Self::EmptyScopes => f.write_str("admin credential must have at least one scope"),
            Self::DuplicateScope => f.write_str("admin credential scopes must be unique"),
            Self::EmptyNetworkScope => {
                f.write_str("network-scoped credential must name at least one network")
            }
            Self::NetworkScopeConflict => f.write_str(
                "network-scoped credential cannot also include the global network_write scope",
            ),
            Self::InvalidNetworkName(network) => {
                write!(
                    f,
                    "invalid network name in admin credential scope: {network}"
                )
            }
            Self::DuplicateNetwork(network) => {
                write!(f, "duplicate network in admin credential scope: {network}")
            }
            Self::DuplicateToken => f.write_str("admin credential tokens must be unique"),
        }
    }
}

impl std::error::Error for AdminCredentialError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    InvalidLength,
    InvalidCharacter,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(
                f,
                "API token must be between {MIN_TOKEN_BYTES} and {MAX_TOKEN_BYTES} bytes"
            ),
            Self::InvalidCharacter => {
                write!(f, "API token must contain only printable non-space ASCII")
            }
        }
    }
}

impl std::error::Error for TokenError {}

#[derive(Clone)]
struct ApiState {
    store: Store,
    identity: Option<IdentityStore>,
    authority_publication_lock: PublicationLock,
}

#[derive(Clone)]
struct RequestId(String);

impl ApiState {
    fn lock_publication(&self) -> Result<PublicationGuard<'_>, ProtocolError> {
        self.authority_publication_lock
            .acquire()
            .map_err(|_| ProtocolError {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "authority_lock_unavailable",
                message: "could not acquire the authority publication lock",
            })
    }
}

pub fn router(store: Store, token: ApiToken) -> Router {
    router_with_rate_limits(store, token, RateLimitConfig::default())
}

/// Builds the local management API with node enrollment and peer authorization routes.
pub fn router_with_identity(store: Store, identity: IdentityStore, token: ApiToken) -> Router {
    router_with_identity_and_rate_limits(store, identity, token, RateLimitConfig::default())
}

/// Builds the administrator API with additional scoped bearer credentials.
/// The original token remains a full administrator for compatibility.
pub fn router_with_admin_credentials(
    store: Store,
    identity: IdentityStore,
    token: ApiToken,
    additional_credentials: Vec<AdminCredential>,
) -> Result<Router, AdminCredentialError> {
    router_with_publication_lock_and_credentials(
        store,
        identity,
        token,
        PublicationLock::default(),
        None,
        additional_credentials,
    )
}

/// Builds the administrator API plus the separate mTLS-only agent router.
/// The caller must add the verified TLS fingerprint extension middleware to the
/// resulting router and must not expose this variant over plaintext HTTP.
pub fn router_with_identity_and_agents(
    store: Store,
    identity: IdentityStore,
    token: ApiToken,
    config: agent::AgentApiConfig,
) -> Router {
    router_with_publication_lock(
        store,
        identity,
        token,
        PublicationLock::default(),
        Some(config),
    )
}

/// Builds the daemon's administrator API and optional mTLS-only agent routes.
/// The daemon shares its publication lock with startup recovery.
/// Enabling agent routes requires a mutual-TLS listener and the verified
/// certificate fingerprint middleware.
pub fn router_with_publication_lock(
    store: Store,
    identity: IdentityStore,
    token: ApiToken,
    lock: PublicationLock,
    agents: Option<agent::AgentApiConfig>,
) -> Router {
    router_with_publication_lock_and_credentials(store, identity, token, lock, agents, Vec::new())
        .expect("no additional credentials cannot conflict")
}

/// Builds the administrator API with extra scoped credentials. The `token` argument
/// remains the compatibility super-admin credential and always has every scope.
pub fn router_with_publication_lock_and_credentials(
    store: Store,
    identity: IdentityStore,
    token: ApiToken,
    lock: PublicationLock,
    agents: Option<agent::AgentApiConfig>,
    additional_credentials: Vec<AdminCredential>,
) -> Result<Router, AdminCredentialError> {
    for (index, credential) in additional_credentials.iter().enumerate() {
        if token.same_token(&credential.token)
            || additional_credentials[..index]
                .iter()
                .any(|earlier| earlier.token.same_token(&credential.token))
        {
            return Err(AdminCredentialError::DuplicateToken);
        }
    }
    let agent_routes = agents.map(|config| agent::router(store.clone(), identity.clone(), config));
    let admin = build_router(
        store,
        Some(identity),
        token,
        RateLimitConfig::default(),
        lock,
        additional_credentials,
    );
    Ok(match agent_routes {
        Some(routes) => admin.merge(routes),
        None => admin,
    })
}

pub fn router_with_rate_limits(store: Store, token: ApiToken, limits: RateLimitConfig) -> Router {
    build_router(
        store,
        None,
        token,
        limits,
        PublicationLock::default(),
        Vec::new(),
    )
}

pub fn router_with_identity_and_rate_limits(
    store: Store,
    identity: IdentityStore,
    token: ApiToken,
    limits: RateLimitConfig,
) -> Router {
    build_router(
        store,
        Some(identity),
        token,
        limits,
        PublicationLock::default(),
        Vec::new(),
    )
}

fn build_router(
    store: Store,
    identity: Option<IdentityStore>,
    token: ApiToken,
    limits: RateLimitConfig,
    authority_publication_lock: PublicationLock,
    additional_credentials: Vec<AdminCredential>,
) -> Router {
    let mut api = Router::new()
        .route("/metrics", get(metrics))
        .route("/v1/audit", get(audit_events))
        .route("/v1/operations", get(operations))
        .route("/v1/operations/{operation_id}", get(operation))
        .route("/v1/networks", get(networks).post(apply_network))
        .route("/v1/networks/{name}", get(network).delete(delete_network))
        .route("/v1/networks/{name}/status", get(network_status))
        .route("/v1/networks/{name}/subnets", get(network_subnets))
        .route("/v1/networks/{name}/gateway", get(network_gateway))
        .route("/v1/networks/{name}/policies", get(network_policies))
        .route("/v1/networks/{name}/routes", get(network_routes))
        .route("/v1/networks/{name}/peers", get(network_peerings))
        .route(
            "/v1/networks/{name}/peers/{peer}",
            post(approve_network_peering).delete(revoke_network_peering),
        )
        .route(
            "/v1/networks/{name}/endpoints",
            get(endpoints).post(create_endpoint),
        )
        .route(
            "/v1/networks/{name}/endpoints/{endpoint}",
            axum::routing::delete(delete_endpoint),
        );
    if identity.is_some() {
        api = api
            .route(
                "/v1/identity/enrollments",
                axum::routing::post(issue_enrollment),
            )
            .route("/v1/identity/enroll", axum::routing::post(enroll_node))
            .route("/v1/networks/{name}/nodes", get(network_nodes))
            .route("/v1/identity/networks/{network}/peers", get(identity_peers))
            .route(
                "/v1/identity/nodes/{identity}/key",
                axum::routing::put(rotate_identity_key),
            )
            .route(
                "/v1/identity/nodes/{identity}/endpoint",
                axum::routing::put(set_identity_endpoint),
            )
            .route(
                "/v1/identity/nodes/{identity}",
                axum::routing::delete(revoke_identity),
            );
        api = api
            .route(
                "/v1/identity/agent-credentials",
                axum::routing::post(provision_agent_credential).put(replace_agent_credential),
            )
            .route(
                "/v1/identity/networks/{network}/nodes/{identity}/agent-credential",
                axum::routing::delete(revoke_agent_credential),
            )
            .route(
                "/v1/identity/networks/{network}/nodes/{identity}/endpoints",
                get(get_agent_endpoints).put(set_agent_endpoints),
            )
            .route(
                "/v1/identity/networks/{network}/nodes/{identity}/status",
                get(get_agent_status),
            );
    }
    let api = api
        .route_layer(middleware::from_fn_with_state(
            AccessState {
                store: store.clone(),
                token,
                additional_credentials: additional_credentials.into(),
                limiter: RateLimiter::new(limits),
                idempotency: IdempotencyCache::default(),
                idempotency_gate: Arc::new(tokio::sync::Mutex::new(())),
            },
            authorize,
        ))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(ApiState {
            store,
            identity,
            authority_publication_lock,
        });

    Router::new()
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({"status":"ok","api":"v1"})) }),
        )
        .merge(api)
        .layer(middleware::from_fn(request_id))
}

async fn request_id(request: Request<Body>, next: Next) -> Response {
    let supplied = request.headers().get(&X_REQUEST_ID).cloned();
    let id = match supplied {
        Some(value) if valid_request_id(value.as_bytes()) => value,
        Some(_) => {
            let id = generated_request_id();
            return (
                StatusCode::BAD_REQUEST,
                [(X_REQUEST_ID.clone(), id)],
                Json(serde_json::json!({"error":{"code":"invalid_request_id","message":"X-Request-ID must be 1-128 safe ASCII characters"}})),
            ).into_response();
        }
        None => generated_request_id(),
    };
    let mut request = request;
    request.extensions_mut().insert(RequestId(
        id.to_str().expect("valid request ID is ASCII").to_owned(),
    ));
    let mut response = next.run(request).await;
    response.headers_mut().insert(X_REQUEST_ID.clone(), id);
    response
}

fn valid_request_id(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn generated_request_id() -> HeaderValue {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let sequence = REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    HeaderValue::from_str(&format!("req-{time:032x}-{sequence:016x}"))
        .expect("generated request ID is valid ASCII")
}

async fn authorize(
    State(access): State<AccessState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let supplied = request
        .headers()
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes);
    let Some(supplied) = supplied else {
        return authentication_required();
    };
    if access.token.authorizes(supplied) {
        let principal = Sha256::digest(supplied).into();
        return authorize_scoped_request(&access, request, next, principal).await;
    }

    let required = required_scope(request.method(), request.uri().path());
    let Some(credential) = access
        .additional_credentials
        .iter()
        .find(|credential| credential.token.authorizes(supplied))
    else {
        return authentication_required();
    };
    let principal = Sha256::digest(supplied).into();
    if required != AdminScope::NetworkWrite && credential.allows(required) {
        return authorize_scoped_request(&access, request, next, principal).await;
    }

    if required == AdminScope::NetworkWrite && credential.allows(AdminScope::NetworkWrite) {
        return authorize_scoped_request(&access, request, next, principal).await;
    }

    if required == AdminScope::NetworkWrite {
        match scoped_write_networks(request).await {
            Ok((request, networks)) if credential.allows_network_write(&networks) => {
                return authorize_scoped_request(&access, request, next, principal).await;
            }
            Ok(_) => return insufficient_scope(required),
            Err(response) => return response,
        }
    }

    insufficient_scope(required)
}

fn insufficient_scope(scope: AdminScope) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": {
                "code": "insufficient_scope",
                "message": format!("credential does not include the {} scope", scope_name(scope))
            }
        })),
    )
        .into_response()
}

async fn scoped_write_networks(
    request: Request<Body>,
) -> Result<(Request<Body>, Vec<String>), Response> {
    let path = request.uri().path();
    if path == "/v1/networks" && request.method() == Method::POST {
        let (parts, body) = request.into_parts();
        let bytes = to_bytes(body, MAX_REQUEST_BODY_BYTES)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE.into_response())?;
        let network = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|body| {
                body.get("network")?
                    .get("name")?
                    .as_str()
                    .map(str::to_owned)
            });
        return Ok((
            Request::from_parts(parts, Body::from(bytes)),
            network.into_iter().collect(),
        ));
    }

    let Some(remainder) = path.strip_prefix("/v1/networks/") else {
        return Ok((request, Vec::new()));
    };
    let Some(name) = remainder.split('/').next().filter(|name| !name.is_empty()) else {
        return Ok((request, Vec::new()));
    };
    // Network names are lowercase ASCII. Reject encoded or otherwise malformed
    // path segments for scoped authorization rather than risk a decode mismatch.
    if name
        .bytes()
        .any(|byte| !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
    {
        return Ok((request, Vec::new()));
    }
    let mut networks = vec![name.to_owned()];
    if (request.method() == Method::POST || request.method() == Method::DELETE)
        && remainder.contains("/peers/")
        && let Some(peer) = remainder
            .split("/peers/")
            .nth(1)
            .and_then(|tail| tail.split('/').next())
    {
        if peer
            .bytes()
            .any(|byte| !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
        {
            return Ok((request, Vec::new()));
        }
        networks.push(peer.to_owned());
    }
    Ok((request, networks))
}

async fn authorize_scoped_request(
    access: &AccessState,
    request: Request<Body>,
    next: Next,
    principal: [u8; 32],
) -> Response {
    if limit_class(request.method(), request.uri().path()).is_none() {
        return authorize_scoped_request_inner(access, request, next, principal).await;
    }
    let actor_fingerprint = principal
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let request_id = request
        .extensions()
        .get::<RequestId>()
        .map(|value| value.0.as_str())
        .unwrap_or("missing-request-id");
    let event_id = match access.store.record_audit_start(
        unix_time_seconds().unwrap_or_default(),
        request_id,
        &actor_fingerprint,
        request.method().as_str(),
        request.uri().path(),
    ) {
        Ok(id) => id,
        Err(error @ StoreError::StorageExhausted { .. }) => {
            return ApiError::from(error).into_response();
        }
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error":{"code":"audit_unavailable","message":"could not persist the management audit event"}})),
            )
                .into_response();
        }
    };
    let mut request = request;
    request.extensions_mut().insert(AuditEventId(event_id));
    let response = authorize_scoped_request_inner(access, request, next, principal).await;
    if access
        .store
        .complete_audit_event(
            event_id,
            unix_time_seconds().unwrap_or_default(),
            response.status().as_u16(),
        )
        .is_err()
    {
        eprintln!("vnetd could not complete management audit event {event_id}");
    }
    response
}

async fn authorize_scoped_request_inner(
    access: &AccessState,
    request: Request<Body>,
    next: Next,
    principal: [u8; 32],
) -> Response {
    if let Some(key) = request.headers().get("idempotency-key").cloned() {
        if limit_class(request.method(), request.uri().path()).is_none() {
            return idempotency_problem(
                StatusCode::BAD_REQUEST,
                "idempotency_key_not_allowed",
                "Idempotency-Key is accepted only on authenticated mutations",
            );
        }
        return run_idempotent(access, request, next, key, principal).await;
    }
    if let Some(class) = limit_class(request.method(), request.uri().path())
        && let Err(error) = access.limiter.check(principal, class)
    {
        return rate_limit_error_response(error);
    }
    next.run(request).await
}

fn rate_limit_error_response(error: RateLimitError) -> Response {
    match error {
        RateLimitError::Limited(retry_after) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after.to_string())],
            Json(serde_json::json!({"error":{"code":"rate_limit_exceeded","message":"authenticated mutation rate limit exceeded"}})),
        )
            .into_response(),
        RateLimitError::Capacity => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error":{"code":"rate_limit_capacity_exceeded","message":"the active rate-limit bucket capacity is full"}})),
        )
            .into_response(),
    }
}

async fn run_idempotent(
    access: &AccessState,
    request: Request<Body>,
    next: Next,
    supplied_key: HeaderValue,
    principal: [u8; 32],
) -> Response {
    let Some(key) = std::str::from_utf8(supplied_key.as_bytes())
        .ok()
        .filter(|key| valid_idempotency_key(key))
        .map(str::to_owned)
    else {
        return idempotency_problem(
            StatusCode::BAD_REQUEST,
            "invalid_idempotency_key",
            "Idempotency-Key must be 1-128 safe ASCII characters",
        );
    };
    let (parts, body) = request.into_parts();
    let request_body = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(body) => body,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let Some(bearer) = parts.headers.get(header::AUTHORIZATION) else {
        return authentication_required();
    };
    let cache_key = IdempotencyKey {
        bearer_fingerprint: Sha256::digest(bearer.as_bytes()).into(),
        key,
    };
    let fingerprint = request_fingerprint(&parts, &request_body);

    // Serializing only keyed mutations closes the same-process check/execute
    // race. The ordinary mutation path remains concurrent.
    let _serial = access.idempotency_gate.lock().await;
    {
        let mut entries = access
            .idempotency
            .0
            .lock()
            .expect("idempotency cache poisoned");
        let now = Instant::now();
        entries.retain(|_, entry| entry.expires_at > now);
        if let Some(cached) = entries.get(&cache_key) {
            if cached.request_fingerprint != fingerprint {
                return idempotency_problem(
                    StatusCode::CONFLICT,
                    "idempotency_key_reused",
                    "Idempotency-Key was already used for a different request",
                );
            }
            let mut response = Response::new(Body::from(cached.body.clone()));
            *response.status_mut() = cached.status;
            *response.headers_mut() = cached.headers.clone();
            return response;
        }
        if entries.len() >= IDEMPOTENCY_MAX_ENTRIES {
            return idempotency_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "idempotency_capacity_exceeded",
                "the temporary idempotency replay cache is full",
            );
        }
    }

    if let Some(class) = limit_class(&parts.method, parts.uri.path())
        && let Err(error) = access.limiter.check(principal, class)
    {
        return rate_limit_error_response(error);
    }

    let response = next
        .run(Request::from_parts(parts, Body::from(request_body)))
        .await;
    if !response.status().is_success() {
        return response;
    }
    let (parts, body) = response.into_parts();
    let body = match to_bytes(body, MAX_REQUEST_BODY_BYTES.saturating_mul(4)).await {
        Ok(body) => body,
        Err(_) => {
            return idempotency_problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "idempotency_response_too_large",
                "the mutation response exceeded the idempotency cache limit",
            );
        }
    };
    let status = parts.status;
    let headers = parts.headers;
    access
        .idempotency
        .0
        .lock()
        .expect("idempotency cache poisoned")
        .insert(
            cache_key,
            CachedMutation {
                request_fingerprint: fingerprint,
                status,
                headers: headers.clone(),
                body: body.clone(),
                expires_at: Instant::now() + IDEMPOTENCY_RETENTION,
            },
        );
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn valid_idempotency_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
}

fn request_fingerprint(parts: &axum::http::request::Parts, body: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    let uri = parts.uri.to_string();
    for field in [
        parts.method.as_str().as_bytes(),
        uri.as_bytes(),
        parts
            .headers
            .get(header::IF_MATCH)
            .map(HeaderValue::as_bytes)
            .unwrap_or_default(),
        parts
            .headers
            .get(header::CONTENT_TYPE)
            .map(HeaderValue::as_bytes)
            .unwrap_or_default(),
        body,
    ] {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field);
    }
    digest.finalize().into()
}

fn idempotency_problem(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (
        status,
        Json(serde_json::json!({"error":{"code":code,"message":message}})),
    )
        .into_response()
}

fn authentication_required() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(serde_json::json!({"error":"authentication required"})),
    )
        .into_response()
}

fn required_scope(method: &Method, path: &str) -> AdminScope {
    if path.starts_with("/v1/identity/") {
        AdminScope::IdentityAdmin
    } else if matches!(*method, Method::GET | Method::HEAD) {
        AdminScope::Read
    } else {
        AdminScope::NetworkWrite
    }
}

fn scope_name(scope: AdminScope) -> &'static str {
    match scope {
        AdminScope::Read => "read",
        AdminScope::NetworkWrite => "network_write",
        AdminScope::IdentityAdmin => "identity_admin",
    }
}

fn limit_class(method: &Method, path: &str) -> Option<LimitClass> {
    if method != Method::POST
        && method != Method::PUT
        && method != Method::PATCH
        && method != Method::DELETE
    {
        return None;
    }
    if matches!(path, "/v1/identity/enrollments" | "/v1/identity/enroll") {
        Some(LimitClass::Enrollment)
    } else {
        Some(LimitClass::Mutation)
    }
}

async fn networks(State(s): State<ApiState>) -> Result<Json<serde_json::Value>, ApiError> {
    let items = s.store.networks()?.into_iter().map(|(name,revision,config)| serde_json::json!({"name":name,"revision":revision,"config":config})).collect::<Vec<_>>();
    Ok(Json(serde_json::json!({"apiVersion":"v1","items":items})))
}

async fn metrics(State(s): State<ApiState>) -> Result<Response, ApiError> {
    use vnet_controller::DesiredState;

    let mut networks = 0usize;
    let mut endpoints = 0usize;
    let mut applied = 0usize;
    let mut pending = 0usize;
    let mut failed = 0usize;
    let mut output = String::from(
        "# HELP vnet_networks Present desired networks.\n# TYPE vnet_networks gauge\n",
    );
    output.push_str(
        "# HELP vnet_endpoints Present desired endpoints.\n# TYPE vnet_endpoints gauge\n",
    );
    output.push_str("# HELP vnet_network_revision Desired revision by network.\n# TYPE vnet_network_revision gauge\n");
    output.push_str("# HELP vnet_network_reconciliation Desired-state reconciliation status (1 for the current state).\n# TYPE vnet_network_reconciliation gauge\n");
    output.push_str("# HELP vnet_agents Latest accepted remote-agent report counts by lease freshness and reported status; this is not a live dataplane probe.\n# TYPE vnet_agents gauge\n");

    for state in s.store.desired_states()? {
        let DesiredState::Present(present) = state else {
            continue;
        };
        networks += 1;
        endpoints += present.endpoints.len();
        let label = prometheus_escape_label(&present.name);
        output.push_str(&format!(
            "vnet_network_revision{{network=\"{label}\"}} {}\n",
            present.revision
        ));
        let reconciliation = s.store.reconciliation_status(&present.name)?;
        let status = match reconciliation {
            Some(status) if status.status == "error" => {
                failed += 1;
                "failed"
            }
            Some(status)
                if status.status == "applied"
                    && status.applied_revision == Some(present.revision) =>
            {
                applied += 1;
                "applied"
            }
            _ => {
                pending += 1;
                "pending"
            }
        };
        output.push_str(&format!(
            "vnet_network_reconciliation{{network=\"{label}\",status=\"{status}\"}} 1\n"
        ));
    }

    output.push_str(&format!(
        "vnet_networks {networks}\nvnet_endpoints {endpoints}\n"
    ));
    output.push_str("# HELP vnet_reconciliations Desired networks by reconciliation status.\n# TYPE vnet_reconciliations gauge\n");
    output.push_str(&format!(
        "vnet_reconciliations{{status=\"applied\"}} {applied}\nvnet_reconciliations{{status=\"pending\"}} {pending}\nvnet_reconciliations{{status=\"failed\"}} {failed}\n"
    ));
    for (freshness, status, count) in s.store.agent_status_counts(unix_time_seconds()?)? {
        output.push_str(&format!(
            "vnet_agents{{freshness=\"{freshness}\",status=\"{status}\"}} {count}\n"
        ));
    }

    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        output,
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    before_id: Option<i64>,
    limit: Option<usize>,
}

async fn audit_events(
    State(s): State<ApiState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) || query.before_id.is_some_and(|id| id <= 0) {
        return Err(ProtocolError {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_audit_query",
            message: "audit limit must be 1-200 and before_id must be positive",
        }
        .into());
    }
    let mut items = s.store.audit_events(query.before_id, limit + 1)?;
    let next_cursor = if items.len() > limit {
        let cursor = items.get(limit - 1).map(|event| event.id);
        items.truncate(limit);
        cursor
    } else {
        None
    };
    Ok(Json(
        serde_json::json!({"items":items,"nextCursor":next_cursor}),
    ))
}

#[derive(Deserialize)]
struct OperationsQuery {
    network: Option<String>,
    before_id: Option<i64>,
    limit: Option<u16>,
}

async fn operations(
    State(s): State<ApiState>,
    Query(query): Query<OperationsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) || query.before_id.is_some_and(|id| id <= 0) {
        return Err(ProtocolError {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_pagination",
            message: "limit must be 1-200 and before_id must be positive",
        }
        .into());
    }
    let (items, next_cursor) =
        s.store
            .operations(query.network.as_deref(), query.before_id, limit)?;
    Ok(Json(
        serde_json::json!({"items":items,"nextCursor":next_cursor}),
    ))
}

async fn operation(
    State(s): State<ApiState>,
    Path(operation_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let item = s.store.operation(&operation_id)?.ok_or(ProtocolError {
        status: StatusCode::NOT_FOUND,
        code: "operation_not_found",
        message: "operation was not found or has expired",
    })?;
    Ok(Json(serde_json::json!({"operation":item})))
}

fn prometheus_escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

async fn network(
    State(s): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    let (revision, config) = s.store.get_network(&name)?;
    Ok((
        [(header::ETAG, etag(revision))],
        Json(serde_json::json!({"apiVersion":"v1","revision":revision,"config":config})),
    )
        .into_response())
}

async fn network_status(
    State(s): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (revision, _) = s.store.get_network(&name)?;
    let observed = s.store.reconciliation_status(&name)?;
    Ok(Json(match observed {
        Some(status) => serde_json::json!({
            "network": name,
            "desiredRevision": revision,
            "observedRevision": status.observed_revision,
            "appliedRevision": status.applied_revision,
            "status": status.status,
            "error": status.error,
        }),
        None => serde_json::json!({
            "network": name,
            "desiredRevision": revision,
            "observedRevision": 0,
            "appliedRevision": null,
            "status": "pending",
            "error": null,
        }),
    }))
}

async fn network_subnets(
    State(s): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (revision, config) = s.store.get_network(&name)?;
    Ok(Json(serde_json::json!({
        "apiVersion": "v1",
        "network": name,
        "revision": revision,
        "state": "desired",
        "items": config.subnets,
    })))
}

async fn network_gateway(
    State(s): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (revision, config) = s.store.get_network(&name)?;
    Ok(Json(serde_json::json!({
        "apiVersion": "v1",
        "network": name,
        "revision": revision,
        "state": if config.gateway.is_some() { "desired" } else { "absent" },
        "gateway": config.gateway,
    })))
}

async fn network_policies(
    State(s): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (revision, config) = s.store.get_network(&name)?;
    Ok(Json(serde_json::json!({
        "apiVersion": "v1",
        "network": name,
        "revision": revision,
        "state": "desired",
        "items": config.policies,
    })))
}

async fn network_routes(
    State(s): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (revision, config) = s.store.get_network(&name)?;
    let mut items = config
        .subnets
        .iter()
        .map(|subnet| {
            serde_json::json!({
                "kind": "local_subnet",
                "destination": subnet.cidr,
                "subnet": subnet.name,
            })
        })
        .collect::<Vec<_>>();
    if let Some(identity) = &s.identity {
        for peer in identity.authorized_peers(&name)? {
            for prefix in peer.allowed_prefixes {
                items.push(serde_json::json!({
                    "kind": "authorized_overlay_prefix",
                    "destination": prefix,
                    "peer": peer.identity,
                    "underlayEndpoint": peer.endpoint,
                }));
            }
        }
    }
    Ok(Json(serde_json::json!({
        "apiVersion": "v1",
        "network": name,
        "revision": revision,
        "state": "desired",
        "items": items,
    })))
}

async fn network_peerings(
    State(s): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let items = s.store.network_peerings(&name)?;
    Ok(Json(serde_json::json!({
        "apiVersion": "v1",
        "network": name,
        "items": items,
    })))
}

async fn approve_network_peering(
    State(s): State<ApiState>,
    Path((name, peer)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (peering, operation_id, revision, peer_revision) =
        mutate_networks_authority(&s, &[name.clone(), peer.clone()], || {
            s.store.approve_network_peering_with_operation(&name, &peer)
        })?;
    let operation_id = operation_id_value(&operation_id)?;
    Ok((
        if peering.active {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        },
        [
            (X_OPERATION_ID.clone(), operation_id),
            (header::ETAG, etag(revision)),
            (X_PEER_ETAG.clone(), etag(peer_revision)),
        ],
        Json(serde_json::json!({"apiVersion":"v1","peering":peering})),
    )
        .into_response())
}

async fn revoke_network_peering(
    State(s): State<ApiState>,
    Path((name, peer)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (operation_id, revision, peer_revision) =
        mutate_networks_authority(&s, &[name.clone(), peer.clone()], || {
            s.store.revoke_network_peering_with_operation(&name, &peer)
        })?;
    let operation_id = operation_id_value(&operation_id)?;
    Ok((
        StatusCode::NO_CONTENT,
        [
            (X_OPERATION_ID.clone(), operation_id),
            (header::ETAG, etag(revision)),
            (X_PEER_ETAG.clone(), etag(peer_revision)),
        ],
    )
        .into_response())
}

async fn apply_network(
    State(s): State<ApiState>,
    headers: HeaderMap,
    Json(config): Json<vnet_core::NetworkConfig>,
) -> Result<Response, ApiError> {
    let expected = optional_if_match(&headers)?;
    let network = config.network.name.clone();
    let result = mutate_network_authority(&s, &network, || {
        s.store.apply_if_revision(&config, expected)
    })?;
    let operation_id = operation_id_header(&s.store, &network, result.revision)?;
    Ok((
        StatusCode::ACCEPTED,
        [
            (header::ETAG, etag(result.revision)),
            (X_OPERATION_ID.clone(), operation_id),
        ],
        Json(serde_json::to_value(result).expect("serializable result")),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateEndpoint {
    subnet: String,
    name: String,
}

async fn create_endpoint(
    State(s): State<ApiState>,
    Path(network): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateEndpoint>,
) -> Result<Response, ApiError> {
    let expected = required_if_match(&headers, &network)?;
    let endpoint = mutate_network_authority(&s, &network, || {
        s.store
            .create_endpoint_if_revision(&network, &body.subnet, &body.name, expected)
    })?;
    let operation_id = operation_id_header(&s.store, &network, expected + 1)?;
    Ok((
        StatusCode::CREATED,
        [
            (header::ETAG, etag(expected + 1)),
            (X_OPERATION_ID.clone(), operation_id),
        ],
        Json(endpoint),
    )
        .into_response())
}

async fn delete_endpoint(
    State(s): State<ApiState>,
    Path((network, endpoint)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let expected = required_if_match(&headers, &network)?;
    let removed = publish_after_store_mutation(&s, &network, || {
        s.store
            .remove_endpoint_if_revision(&network, &endpoint, expected)
    })?;
    let operation_id = operation_id_header(&s.store, &network, expected + 1)?;
    Ok((
        StatusCode::ACCEPTED,
        [
            (header::ETAG, etag(expected + 1)),
            (X_OPERATION_ID.clone(), operation_id),
        ],
        Json(serde_json::json!({"status":"deleting","endpoint":removed})),
    )
        .into_response())
}

async fn delete_network(
    State(s): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let expected = required_if_match(&headers, &name)?;
    publish_after_store_mutation(&s, &name, || {
        s.store.remove_network_if_revision(&name, expected)
    })?;
    let operation_id = operation_id_header(&s.store, &name, expected + 1)?;
    Ok((
        StatusCode::ACCEPTED,
        [(X_OPERATION_ID.clone(), operation_id)],
        Json(serde_json::json!({"network":name,"status":"deleting"})),
    )
        .into_response())
}

async fn endpoints(
    State(s): State<ApiState>,
    Path(network): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::json!({"items":s.store.endpoints(Some(&network))?}),
    ))
}

const MAX_ENROLLMENT_LIFETIME_SECONDS: u64 = 24 * 60 * 60;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssueEnrollment {
    network: String,
    identity: String,
    prefixes: Vec<ipnet::IpNet>,
    expires_in_seconds: u64,
}

async fn issue_enrollment(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Json(body): Json<IssueEnrollment>,
) -> Result<Response, ApiError> {
    if !(1..=MAX_ENROLLMENT_LIFETIME_SECONDS).contains(&body.expires_in_seconds) {
        return Err(ProtocolError {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_enrollment_lifetime",
            message: "expiresInSeconds must be between 1 and 86400",
        }
        .into());
    }
    vnet_core::validate_name(&body.network).map_err(|_| IdentityError::InvalidValue)?;
    validate_audit_identity(&body.identity)?;
    if body.prefixes.is_empty() {
        return Err(IdentityError::EmptyPrefixes.into());
    }
    let now = unix_time_seconds()?;
    let expires_at = now
        .checked_add(body.expires_in_seconds as i64)
        .ok_or(ProtocolError {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_enrollment_lifetime",
            message: "enrollment expiry is out of range",
        })?;
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::EnrollmentIssue,
        Some(&body.network),
        Some(&body.identity),
    )?;
    let token = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store")
        .issue_enrollment_at(
            &body.network,
            &body.identity,
            &body.prefixes,
            now,
            expires_at,
        )?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"token":token.secret,"network":token.network,"expiresAt":token.expires_at})),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnrollNode {
    token: String,
    tunnel_public_key: String,
}

async fn enroll_node(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Json(body): Json<EnrollNode>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let identity_store = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store");
    let _authority_guard = s.lock_publication()?;
    validate_audit_identity(&body.token)?;
    validate_audit_identity(&body.tunnel_public_key)?;
    let network = identity_store.enrollment_network(&body.token)?;
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::EnrollmentConsume,
        Some(&network),
        None,
    )?;
    let generations = authority::mark_network_dirty(&s.store, identity_store, &network)?;
    let node = identity_store.enroll(&body.token, &body.tunnel_public_key, unix_time_seconds()?)?;
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::EnrollmentConsume,
        Some(&network),
        Some(&node.identity),
    )?;
    authority::publish_network(&s.store, identity_store, &network, &generations)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "identity":node.identity,
            "network":node.network,
            "tunnelPublicKey":node.tunnel_public_key,
            "authorizedPrefixes":node.authorized_prefixes,
        })),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RotateIdentityKey {
    network: Option<String>,
    expected_current_key: String,
    new_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetIdentityEndpoint {
    network: Option<String>,
    endpoint: std::net::SocketAddr,
}

async fn set_identity_endpoint(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Path(identity): Path<String>,
    Json(body): Json<SetIdentityEndpoint>,
) -> Result<StatusCode, ApiError> {
    let identity_store = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store");
    validate_audit_identity(&identity)?;
    let audit_network = match body.network.clone() {
        Some(network) => Some(network),
        None => {
            let networks = identity_store.membership_networks(&identity)?;
            (networks.len() == 1).then(|| networks[0].clone())
        }
    };
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::MembershipEndpointSet,
        audit_network.as_deref(),
        Some(&identity),
    )?;
    mutate_identity_authority(
        &s,
        || match body.network.clone() {
            Some(network) => Ok(vec![network]),
            None => identity_store.membership_networks(&identity),
        },
        || {
            identity_store.set_membership_endpoint(
                body.network.as_deref(),
                &identity,
                body.endpoint,
            )
        },
    )?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_identity_key(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Path(identity): Path<String>,
    Json(body): Json<RotateIdentityKey>,
) -> Result<StatusCode, ApiError> {
    let identity_store = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store");
    validate_audit_identity(&identity)?;
    let audit_network = match body.network.clone() {
        Some(network) => Some(network),
        None => {
            let networks = identity_store.membership_networks(&identity)?;
            (networks.len() == 1).then(|| networks[0].clone())
        }
    };
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::MembershipKeyRotate,
        audit_network.as_deref(),
        Some(&identity),
    )?;
    mutate_identity_authority(
        &s,
        || match body.network.clone() {
            Some(network) => Ok(vec![network]),
            None => identity_store.membership_networks(&identity),
        },
        || {
            identity_store.rotate_membership_key(
                body.network.as_deref(),
                &identity,
                &body.expected_current_key,
                &body.new_key,
            )
        },
    )?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_identity(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Path(identity): Path<String>,
) -> Result<StatusCode, ApiError> {
    let identity_store = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store");
    validate_audit_identity(&identity)?;
    let _networks = identity_store.membership_networks(&identity)?;
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::MembershipRevoke,
        None,
        Some(&identity),
    )?;
    mutate_identity_authority(
        &s,
        || identity_store.membership_networks(&identity),
        || identity_store.revoke(&identity),
    )?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProvisionAgentCredential {
    network: String,
    identity: String,
    fingerprint: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReplaceAgentCredential {
    network: String,
    identity: String,
    expected_fingerprint: String,
    new_fingerprint: String,
}

async fn provision_agent_credential(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Json(body): Json<ProvisionAgentCredential>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::AgentCredentialProvision,
        Some(&body.network),
        Some(&body.identity),
    )?;
    let credential = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store")
        .provision_agent_credential(&body.network, &body.identity, &body.fingerprint)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "network":credential.network,
            "identity":credential.identity,
            "fingerprint":credential.fingerprint,
        })),
    ))
}

async fn replace_agent_credential(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Json(body): Json<ReplaceAgentCredential>,
) -> Result<Json<serde_json::Value>, ApiError> {
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::AgentCredentialReplace,
        Some(&body.network),
        Some(&body.identity),
    )?;
    let credential = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store")
        .replace_agent_credential(
            &body.network,
            &body.identity,
            &body.expected_fingerprint,
            &body.new_fingerprint,
        )?;
    Ok(Json(serde_json::json!({
        "network":credential.network,
        "identity":credential.identity,
        "fingerprint":credential.fingerprint,
    })))
}

async fn revoke_agent_credential(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Path((network, identity)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::AgentCredentialRevoke,
        Some(&network),
        Some(&identity),
    )?;
    s.identity
        .as_ref()
        .expect("identity routes require an identity store")
        .revoke_agent_credential(&network, &identity)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetAgentEndpoints {
    endpoint_ids: Vec<String>,
}

async fn get_agent_status(
    State(s): State<ApiState>,
    Path((network, identity)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let view = s
        .store
        .node_authority_status(&identity, &network)?
        .ok_or_else(|| IdentityError::NodeNotFound(identity.clone()))?;
    let now = unix_time_seconds()?;
    let (freshness, last_report) = match view.last_report {
        Some((report, expires_at)) => {
            let freshness = if (report.received_at..expires_at).contains(&now) {
                "recent"
            } else {
                "stale"
            };
            (
                freshness,
                Some(serde_json::json!({
                    "status": report.status,
                    "observedRevision": report.observed_revision,
                    "appliedRevision": report.applied_revision,
                    "receivedAt": report.received_at,
                    "contactAgeSeconds": now.saturating_sub(report.received_at).max(0),
                    "grantExpiresAt": expires_at,
                })),
            )
        }
        None => ("neverReported", None),
    };
    Ok(Json(serde_json::json!({
        "identity": identity,
        "network": network,
        "desiredRevision": view.desired_revision,
        "publicationPending": view.publication_pending,
        "freshness": freshness,
        "lastReport": last_report,
    })))
}

async fn get_agent_endpoints(
    State(s): State<ApiState>,
    Path((network, identity)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let peers = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store")
        .authorized_peers(&network)?;
    if !peers.iter().any(|peer| peer.identity == identity) {
        return Err(IdentityError::NodeNotFound(identity).into());
    }
    let endpoints = s.store.assigned_endpoints(&identity, &network)?;
    Ok(Json(
        serde_json::json!({"network":network,"identity":identity,"items":endpoints}),
    ))
}

async fn set_agent_endpoints(
    State(s): State<ApiState>,
    Extension(event): Extension<AuditEventId>,
    Path((network, identity)): Path<(String, String)>,
    Json(body): Json<SetAgentEndpoints>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _authority_guard = s.lock_publication()?;
    let peers = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store")
        .authorized_peers(&network)?;
    if !peers.iter().any(|peer| peer.identity == identity) {
        return Err(IdentityError::NodeNotFound(identity).into());
    }
    audit_identity(
        &s.store,
        event,
        IdentityAuditOperation::AgentEndpointAssignmentsSet,
        Some(&network),
        Some(&identity),
    )?;
    s.store
        .set_agent_endpoints(&identity, &network, &body.endpoint_ids)?;
    let generations = current_authority_generations(&s.store, &network)?;
    if let Some(identity_store) = s.identity.as_ref() {
        authority::publish_network(&s.store, identity_store, &network, &generations)?;
    }
    let endpoints = s.store.assigned_endpoints(&identity, &network)?;
    Ok(Json(
        serde_json::json!({"network":network,"identity":identity,"items":endpoints}),
    ))
}

fn current_authority_generations(
    store: &Store,
    network: &str,
) -> Result<std::collections::BTreeMap<String, i64>, ApiError> {
    Ok(store
        .authority_assignments(Some(network))?
        .into_iter()
        .map(|assignment| (assignment.node, assignment.generation))
        .collect())
}

fn mutate_network_authority<T>(
    state: &ApiState,
    network: &str,
    operation: impl FnOnce() -> Result<T, StoreError>,
) -> Result<T, ApiError> {
    let _authority_guard = state.lock_publication()?;
    let networks = peered_networks(&state.store, &[network.to_owned()])?;
    let generations = if let Some(identity) = state.identity.as_ref() {
        let mut generations = std::collections::BTreeMap::new();
        for network in &networks {
            generations.insert(
                network.clone(),
                authority::mark_network_dirty(&state.store, identity, network)?,
            );
        }
        generations
    } else {
        std::collections::BTreeMap::new()
    };
    let result = operation();
    if let Some(identity) = state.identity.as_ref() {
        for network in &networks {
            if let Some(network_generations) = generations.get(network) {
                authority::publish_network(&state.store, identity, network, network_generations)?;
            }
        }
    }
    result.map_err(ApiError::from)
}

fn mutate_networks_authority<T>(
    state: &ApiState,
    networks: &[String],
    operation: impl FnOnce() -> Result<T, StoreError>,
) -> Result<T, ApiError> {
    let _authority_guard = state.lock_publication()?;
    let networks = peered_networks(&state.store, networks)?;
    let mut networks = networks.to_vec();
    networks.sort();
    networks.dedup();
    let mut generations = std::collections::BTreeMap::new();
    if let Some(identity) = state.identity.as_ref() {
        for network in &networks {
            generations.insert(
                network.clone(),
                authority::mark_network_dirty(&state.store, identity, network)?,
            );
        }
    }
    let result = operation();
    if let Some(identity) = state.identity.as_ref() {
        for network in &networks {
            if let Some(network_generations) = generations.get(network) {
                authority::publish_network(&state.store, identity, network, network_generations)?;
            }
        }
    }
    result.map_err(ApiError::from)
}

fn publish_after_store_mutation<T>(
    state: &ApiState,
    network: &str,
    operation: impl FnOnce() -> Result<T, StoreError>,
) -> Result<T, ApiError> {
    let _authority_guard = state.lock_publication()?;
    let networks = peered_networks(&state.store, &[network.to_owned()])?;
    if let Some(identity) = state.identity.as_ref() {
        // Removing an endpoint changes direct-peer inventories in every active
        // peered network, so fence all affected assignments before the store
        // transaction. The endpoint removal transaction also advances its own
        // network's generation; publication below reloads the final values.
        for affected_network in &networks {
            authority::mark_network_dirty(&state.store, identity, affected_network)?;
        }
    }
    let result = operation();
    if let Some(identity) = state.identity.as_ref() {
        for network in &networks {
            let generations = current_authority_generations(&state.store, network)?;
            authority::publish_network(&state.store, identity, network, &generations)?;
        }
    }
    result.map_err(ApiError::from)
}

fn mutate_identity_authority<T>(
    state: &ApiState,
    network_lookup: impl FnOnce() -> Result<Vec<String>, IdentityError>,
    operation: impl FnOnce() -> Result<T, IdentityError>,
) -> Result<T, ApiError> {
    let _authority_guard = state.lock_publication()?;
    let networks = peered_networks(&state.store, &network_lookup()?)?;
    let mut generations = std::collections::BTreeMap::new();
    if let Some(identity) = state.identity.as_ref() {
        for network in &networks {
            generations.insert(
                network.clone(),
                authority::mark_network_dirty(&state.store, identity, network)?,
            );
        }
    }
    let result = operation();
    if let Some(identity) = state.identity.as_ref() {
        for network in &networks {
            if let Some(network_generations) = generations.get(network) {
                authority::publish_network(&state.store, identity, network, network_generations)?;
            }
        }
    }
    result.map_err(ApiError::from)
}

fn peered_networks(store: &Store, networks: &[String]) -> Result<Vec<String>, ApiError> {
    let mut expanded = std::collections::BTreeSet::new();
    for network in networks {
        expanded.insert(network.clone());
        match store.network_peerings(network) {
            Ok(peerings) => {
                for peering in peerings.into_iter().filter(|p| p.active) {
                    expanded.insert(peering.peer);
                }
            }
            Err(StoreError::NotFound(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(expanded.into_iter().collect())
}

async fn identity_peers(
    State(s): State<ApiState>,
    Path(network): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let items = s
        .identity
        .as_ref()
        .expect("identity routes require an identity store")
        .authorized_peers(&network)?
        .into_iter()
        .map(|peer| {
            serde_json::json!({
                "identity":peer.identity,
                "tunnelPublicKey":peer.tunnel_public_key,
                "endpoint":peer.endpoint,
                "allowedPrefixes":peer.allowed_prefixes,
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(serde_json::json!({"network":network,"items":items})))
}

async fn network_nodes(
    State(s): State<ApiState>,
    Path(network): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    identity_peers(State(s), Path(network)).await
}

fn unix_time_seconds() -> Result<i64, ProtocolError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ProtocolError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "clock_error",
            message: "system clock is before the Unix epoch",
        })?
        .as_secs();
    i64::try_from(seconds).map_err(|_| ProtocolError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        code: "clock_error",
        message: "system clock is out of range",
    })
}

#[derive(Debug)]
enum ApiError {
    Store(StoreError),
    Identity(IdentityError),
    Protocol(ProtocolError),
    Authority(authority::AuthorityError),
}
impl From<StoreError> for ApiError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}
impl From<ProtocolError> for ApiError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}
impl From<IdentityError> for ApiError {
    fn from(value: IdentityError) -> Self {
        Self::Identity(value)
    }
}
impl From<authority::AuthorityError> for ApiError {
    fn from(value: authority::AuthorityError) -> Self {
        Self::Authority(value)
    }
}
impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let error = match self {
            ApiError::Store(error) => error,
            ApiError::Protocol(error) => return error.into_response(),
            ApiError::Identity(error) => return identity_error(error),
            ApiError::Authority(
                error @ (authority::AuthorityError::Store(StoreError::StorageExhausted { .. })
                | authority::AuthorityError::Identity(IdentityError::StorageExhausted {
                    ..
                })),
            ) => {
                return (
                    StatusCode::INSUFFICIENT_STORAGE,
                    Json(serde_json::json!({"error":{"code":"storage_exhausted","message":format!("{error}. Authority publication is pending and agents remain blocked.")}})),
                ).into_response();
            }
            ApiError::Authority(_) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({"error":{"code":"authority_publication_unavailable","message":"authority publication is pending; agents remain blocked"}})),
                )
                    .into_response();
            }
        };
        if let StoreError::RevisionMismatch {
            expected, current, ..
        } = &error
        {
            return (
                PRECONDITION_FAILED,
                [(header::ETAG, etag(*current))],
                Json(serde_json::json!({"error":{"code":"revision_mismatch","message":error.to_string(),"expectedRevision":expected,"currentRevision":current}})),
            ).into_response();
        }
        let status = match &error {
            StoreError::StorageExhausted { .. } => StatusCode::INSUFFICIENT_STORAGE,
            StoreError::NotFound(_)
            | StoreError::EndpointNotFound { .. }
            | StoreError::PeeringNotFound { .. }
            | StoreError::SubnetNotFound { .. } => StatusCode::NOT_FOUND,
            StoreError::EndpointExists(_)
            | StoreError::EndpointAssigned { .. }
            | StoreError::VmEndpointAssignmentUnsupported { .. }
            | StoreError::EndpointDeletionPending(_)
            | StoreError::Exhausted(_)
            | StoreError::TransitSlotsExhausted(_)
            | StoreError::EndpointLimitExceeded { .. }
            | StoreError::NetworkLimitExceeded { .. }
            | StoreError::AgentAssignmentLimitExceeded { .. }
            | StoreError::DeletionPending(_)
            | StoreError::NetworkInUse(_)
            | StoreError::PeerPrefixOverlap
            | StoreError::SelfPeering => StatusCode::CONFLICT,
            StoreError::Validation(vnet_core::ValidationError::ResourceLimitExceeded {
                ..
            }) => StatusCode::UNPROCESSABLE_ENTITY,
            StoreError::Validation(_) => StatusCode::BAD_REQUEST,
            StoreError::InvalidEndpointAssignment => StatusCode::BAD_REQUEST,
            StoreError::PreconditionRequired(_) => PRECONDITION_REQUIRED,
            StoreError::RevisionMismatch { .. } => unreachable!(),
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let code = if status == StatusCode::INSUFFICIENT_STORAGE {
            "storage_exhausted"
        } else if matches!(error, StoreError::EndpointLimitExceeded { .. }) {
            "endpoint_limit_exceeded"
        } else if matches!(
            error,
            StoreError::NetworkLimitExceeded { .. }
                | StoreError::AgentAssignmentLimitExceeded { .. }
                | StoreError::Validation(vnet_core::ValidationError::ResourceLimitExceeded { .. })
        ) {
            "resource_limit_exceeded"
        } else if status == PRECONDITION_REQUIRED {
            "precondition_required"
        } else {
            "request_failed"
        };
        (
            status,
            Json(serde_json::json!({"error":{"code":code,"message":error.to_string()}})),
        )
            .into_response()
    }
}

fn identity_error(error: IdentityError) -> Response {
    let (status, code) = match &error {
        IdentityError::ResourceLimitExceeded { .. } => {
            (StatusCode::CONFLICT, "resource_limit_exceeded")
        }
        IdentityError::NetworkRequired
        | IdentityError::InvalidValue
        | IdentityError::InvalidCertificateFingerprint
        | IdentityError::InvalidEndpoint
        | IdentityError::EmptyPrefixes => (StatusCode::BAD_REQUEST, "invalid_identity_request"),
        IdentityError::InvalidToken => (StatusCode::UNAUTHORIZED, "invalid_enrollment_token"),
        IdentityError::ExpiredToken => (StatusCode::GONE, "expired_enrollment_token"),
        IdentityError::DuplicateIdentity(_)
        | IdentityError::DuplicateKey
        | IdentityError::PrefixConflict { .. } => (StatusCode::CONFLICT, "identity_conflict"),
        IdentityError::NodeNotFound(_) => (StatusCode::NOT_FOUND, "node_not_found"),
        IdentityError::AgentCredentialNotFound => {
            (StatusCode::NOT_FOUND, "agent_credential_not_found")
        }
        IdentityError::AgentCredentialMismatch => {
            (PRECONDITION_FAILED, "agent_credential_mismatch")
        }
        IdentityError::RotationMismatch | IdentityError::IdentityKeyMismatch => {
            (PRECONDITION_FAILED, "key_mismatch")
        }
        IdentityError::StorageExhausted { .. } => {
            (StatusCode::INSUFFICIENT_STORAGE, "storage_exhausted")
        }
        IdentityError::DatabaseLimitExceeded { .. }
        | IdentityError::Io(_)
        | IdentityError::Sql(_)
        | IdentityError::Random(_)
        | IdentityError::Stored(_) => (StatusCode::INTERNAL_SERVER_ERROR, "identity_store_error"),
    };
    (
        status,
        Json(serde_json::json!({"error":{"code":code,"message":error.to_string()}})),
    )
        .into_response()
}

#[derive(Debug)]
struct ProtocolError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl IntoResponse for ProtocolError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({"error":{"code":self.code,"message":self.message}})),
        )
            .into_response()
    }
}

fn optional_if_match(headers: &HeaderMap) -> Result<Option<i64>, ProtocolError> {
    headers
        .get(header::IF_MATCH)
        .map(parse_if_match)
        .transpose()
}

fn required_if_match(headers: &HeaderMap, network: &str) -> Result<i64, ApiError> {
    match optional_if_match(headers) {
        Ok(Some(revision)) => Ok(revision),
        Ok(None) => Err(ApiError::Store(StoreError::PreconditionRequired(
            network.into(),
        ))),
        Err(error) => Err(ApiError::Protocol(error)),
    }
}

fn parse_if_match(value: &HeaderValue) -> Result<i64, ProtocolError> {
    let raw = value.to_str().ok().map(str::trim).unwrap_or("");
    let raw = raw
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(raw);
    raw.parse::<i64>()
        .ok()
        .filter(|revision| *revision >= 0)
        .ok_or(ProtocolError {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_if_match",
            message: "If-Match must contain one non-negative numeric revision",
        })
}

fn etag(revision: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{revision}\"")).expect("revision ETag is valid")
}

fn operation_id_header(
    store: &Store,
    network: &str,
    revision: i64,
) -> Result<HeaderValue, ApiError> {
    let id = store
        .operation_id_for_revision(network, revision)?
        .ok_or_else(|| StoreError::Stored("accepted mutation has no durable operation".into()))?;
    HeaderValue::from_str(&id).map_err(|_| {
        StoreError::Stored("operation ID is not a valid HTTP header value".into()).into()
    })
}

fn operation_id_value(id: &str) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(id).map_err(|_| {
        StoreError::Stored("operation ID is not a valid HTTP header value".into()).into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::{Request, header},
    };
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn test_router() -> Router {
        router(Store::in_memory().unwrap(), ApiToken::new(TOKEN).unwrap())
    }

    fn identity_router() -> Router {
        router_with_identity(
            Store::in_memory().unwrap(),
            vnet_identity::IdentityStore::in_memory().unwrap(),
            ApiToken::new(TOKEN).unwrap(),
        )
    }

    fn scoped_router() -> Router {
        router_with_admin_credentials(
            Store::in_memory().unwrap(),
            IdentityStore::in_memory().unwrap(),
            ApiToken::new(TOKEN).unwrap(),
            vec![
                AdminCredential::new("read-token-0123456789abcdef0123456789", [AdminScope::Read])
                    .unwrap(),
                AdminCredential::new(
                    "network-token-0123456789abcdef012345",
                    [AdminScope::NetworkWrite],
                )
                .unwrap(),
                AdminCredential::new(
                    "identity-token-0123456789abcdef012345",
                    [AdminScope::IdentityAdmin],
                )
                .unwrap(),
            ],
        )
        .unwrap()
    }

    fn network_body() -> &'static str {
        r#"{"network":{"name":"production","cidr":"10.100.0.0/16"},"subnets":[{"name":"frontend","cidr":"10.100.1.0/24"}]}"#
    }

    pub(super) fn storage_test_path(table: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("vnet-{table}-{}.sqlite", std::process::id()));
        std::fs::File::create_new(&path).unwrap();
        path
    }

    // Exhaust SQLite's AUTOINCREMENT rowids in a trigger. This makes the next
    // insert on the selected table return a real SQLITE_FULL without a large file.
    pub(super) fn exhaust_inserts(path: &std::path::Path, table: &str) {
        let sql = format!(
            "CREATE TABLE full_rows(id INTEGER PRIMARY KEY AUTOINCREMENT);
             INSERT INTO full_rows VALUES (9223372036854775807);
             CREATE TRIGGER full_insert BEFORE INSERT ON {table} BEGIN
                 INSERT INTO full_rows VALUES (NULL);
             END;"
        );
        let python = if cfg!(windows) { "python" } else { "python3" };
        let status = std::process::Command::new(python)
            .args([
                "-c",
                "import sqlite3, sys; sqlite3.connect(sys.argv[1]).executescript(sys.argv[2])",
            ])
            .arg(path)
            .arg(sql)
            .status()
            .unwrap();
        assert!(status.success());
    }

    async fn storage_exhausted_message(response: Response) -> String {
        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "storage_exhausted");
        body["error"]["message"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn storage_exhausted_preserves_direct_and_wrapped_causes() {
        let controller = || StoreError::StorageExhausted {
            limit_bytes: vnet_controller::MAX_CONTROLLER_DATABASE_BYTES,
        };
        let identity = || IdentityError::StorageExhausted {
            limit_bytes: vnet_identity::MAX_IDENTITY_DATABASE_BYTES,
        };
        for error in [
            ApiError::Store(controller()),
            ApiError::Identity(identity()),
        ] {
            let message = storage_exhausted_message(error.into_response()).await;
            assert!(message.contains("limit"));
            assert!(message.contains("filesystem"));
        }
        for error in [
            authority::AuthorityError::Store(controller()),
            authority::AuthorityError::Identity(identity()),
        ] {
            let message = storage_exhausted_message(ApiError::from(error).into_response()).await;
            assert!(message.contains("publication is pending"));
            assert!(message.contains("agents remain blocked"));
            assert!(!message.contains("rolled back"));
        }
    }

    #[tokio::test]
    async fn storage_exhausted_at_audit_start_blocks_the_mutation() {
        let path = storage_test_path("audit_events");
        let store = Store::open(&path).unwrap();
        exhaust_inserts(&path, "audit_events");
        let app = router(store.clone(), ApiToken::new(TOKEN).unwrap());
        let response = app
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let absent = matches!(
            store.get_network("production"),
            Err(StoreError::NotFound(_))
        );
        drop(store);
        std::fs::remove_file(path).unwrap();
        assert!(absent);
        storage_exhausted_message(response).await;
    }

    fn authorized(builder: axum::http::request::Builder) -> axum::http::request::Builder {
        builder
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
    }

    fn authorized_as(
        builder: axum::http::request::Builder,
        token: &str,
    ) -> axum::http::request::Builder {
        builder
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
    }

    #[tokio::test]
    async fn admin_credentials_are_limited_to_their_configured_scopes() {
        const READ: &str = "read-token-0123456789abcdef0123456789";
        const NETWORK_WRITE: &str = "network-token-0123456789abcdef012345";
        const IDENTITY_ADMIN: &str = "identity-token-0123456789abcdef012345";

        let app = scoped_router();
        let read = app
            .clone()
            .oneshot(
                authorized_as(Request::get("/v1/networks"), READ)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read.status(), StatusCode::OK);

        let operations_read = app
            .clone()
            .oneshot(
                authorized_as(Request::get("/v1/operations"), READ)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(operations_read.status(), StatusCode::OK);

        let operations_write = app
            .clone()
            .oneshot(
                authorized_as(Request::get("/v1/operations"), NETWORK_WRITE)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(operations_write.status(), StatusCode::FORBIDDEN);

        let operation_write = app
            .clone()
            .oneshot(
                authorized_as(
                    Request::get("/v1/operations/op_0000000000000000000000000000000000000000000000000000000000000000"),
                    NETWORK_WRITE,
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(operation_write.status(), StatusCode::FORBIDDEN);

        let read_identity = app
            .clone()
            .oneshot(
                authorized_as(Request::get("/v1/identity/networks/production/peers"), READ)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_identity.status(), StatusCode::FORBIDDEN);

        let read_write = app
            .clone()
            .oneshot(
                authorized_as(Request::post("/v1/networks"), READ)
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_write.status(), StatusCode::FORBIDDEN);

        let write = app
            .clone()
            .oneshot(
                authorized_as(Request::post("/v1/networks"), NETWORK_WRITE)
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write.status(), StatusCode::ACCEPTED);

        let network_credential_issue = app
            .clone()
            .oneshot(
                authorized_as(Request::post("/v1/identity/enrollments"), NETWORK_WRITE)
                    .body(Body::from(
                        r#"{"network":"production","identity":"node-a","prefixes":["10.100.0.0/24"],"expiresInSeconds":300}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(network_credential_issue.status(), StatusCode::FORBIDDEN);

        let identity_read = app
            .clone()
            .oneshot(
                authorized_as(
                    Request::get("/v1/identity/networks/production/peers"),
                    IDENTITY_ADMIN,
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(identity_read.status(), StatusCode::OK);

        let identity_write = app
            .clone()
            .oneshot(
                authorized_as(Request::post("/v1/identity/enrollments"), IDENTITY_ADMIN)
                    .body(Body::from(
                        r#"{"network":"production","identity":"node-a","prefixes":["10.100.0.0/24"],"expiresInSeconds":300}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(identity_write.status(), StatusCode::CREATED);

        let unknown_bearer = app
            .clone()
            .oneshot(
                authorized_as(
                    Request::get("/v1/networks"),
                    "unknown-token-0123456789abcdef012345",
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_bearer.status(), StatusCode::UNAUTHORIZED);

        let legacy_admin = app
            .oneshot(
                authorized(Request::post("/v1/networks/production/endpoints"))
                    .header(header::IF_MATCH, "1")
                    .body(Body::from(r#"{"subnet":"frontend","name":"web"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy_admin.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn network_scoped_write_credentials_cannot_cross_network_boundaries() {
        const PRODUCTION_WRITE: &str = "production-token-0123456789abcdef012345";
        let app = router_with_admin_credentials(
            Store::in_memory().unwrap(),
            IdentityStore::in_memory().unwrap(),
            ApiToken::new(TOKEN).unwrap(),
            vec![
                AdminCredential::new_network_scoped(
                    PRODUCTION_WRITE,
                    [AdminScope::Read],
                    ["production".to_owned()],
                )
                .unwrap(),
            ],
        )
        .unwrap();

        let created = app
            .clone()
            .oneshot(
                authorized_as(Request::post("/v1/networks"), PRODUCTION_WRITE)
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::ACCEPTED);

        let endpoint = app
            .clone()
            .oneshot(
                authorized_as(
                    Request::post("/v1/networks/production/endpoints")
                        .header(header::IF_MATCH, "1"),
                    PRODUCTION_WRITE,
                )
                .body(Body::from(r#"{"subnet":"frontend","name":"web"}"#))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(endpoint.status(), StatusCode::CREATED);

        let other_network = network_body().replace("production", "analytics");
        let denied_create = app
            .clone()
            .oneshot(
                authorized_as(Request::post("/v1/networks"), PRODUCTION_WRITE)
                    .body(Body::from(other_network))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied_create.status(), StatusCode::FORBIDDEN);

        let denied_peer = app
            .oneshot(
                authorized_as(
                    Request::post("/v1/networks/production/peers/analytics"),
                    PRODUCTION_WRITE,
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied_peer.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_reads_independent_recent_stale_and_unreported_node_states() {
        let store = Store::in_memory().unwrap();
        store.set_authority_controller("controller-a").unwrap();
        let app = router_with_identity(
            store.clone(),
            IdentityStore::in_memory().unwrap(),
            ApiToken::new(TOKEN).unwrap(),
        );
        let now = unix_time_seconds().unwrap();
        for (node, issued_at) in [("offline", now - 200), ("online", now), ("new", now)] {
            let generation = store.begin_authority_publication(node, "blue").unwrap();
            let snap = store
                .publish_authority(
                    node,
                    "blue",
                    generation,
                    &serde_json::json!({"state":"present"}),
                )
                .unwrap();
            if node != "new" {
                let grant = store
                    .issue_lease(node, "blue", "contact", 60, issued_at)
                    .unwrap();
                store
                    .record_agent_status(
                        &vnet_controller::AgentStatusReport {
                            controller: "controller-a".into(),
                            node: node.into(),
                            network: "blue".into(),
                            grant_id: grant.grant_id,
                            report_sequence: 1,
                            observed_revision: snap.revision,
                            applied_revision: Some(snap.revision),
                            status: "applied".into(),
                            received_at: issued_at,
                        },
                        issued_at,
                    )
                    .unwrap();
            }
        }
        let uri = |node: &str| format!("/v1/identity/networks/blue/nodes/{node}/status");
        let denied = app
            .clone()
            .oneshot(Request::get(uri("offline")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        for (node, freshness) in [
            ("offline", "stale"),
            ("online", "recent"),
            ("new", "neverReported"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    authorized(Request::get(uri(node)))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let view: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(view["freshness"], freshness);
            assert_eq!(view["identity"], node);
            if node == "new" {
                assert!(view["lastReport"].is_null());
                continue;
            }
            assert_eq!(view["lastReport"]["status"], "applied");
            assert_eq!(
                view["lastReport"]["appliedRevision"],
                view["desiredRevision"]
            );
            if node == "offline" {
                assert!(view["lastReport"]["contactAgeSeconds"].as_i64().unwrap() >= 200);
            }
        }
        let missing = app
            .oneshot(
                authorized(Request::get(
                    "/v1/identity/networks/green/nodes/online/status",
                ))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn v1_routes_reject_requests_without_a_bearer_token() {
        let response = test_router()
            .oneshot(Request::get("/v1/networks").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Bearer"
        );
    }

    #[tokio::test]
    async fn v1_routes_reject_an_incorrect_bearer_token() {
        let response = test_router()
            .oneshot(
                Request::get("/v1/networks")
                    .header(header::AUTHORIZATION, "Bearer incorrect-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn v1_routes_accept_the_configured_bearer_token() {
        let response = test_router()
            .oneshot(
                Request::get("/v1/networks")
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn policy_and_route_reads_are_authenticated_and_revisioned() {
        const PUBLIC_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
        let store = Store::in_memory().unwrap();
        let mut config: vnet_core::NetworkConfig = serde_json::from_str(network_body()).unwrap();
        config.policies.push(vnet_core::PolicySpec {
            name: "web".into(),
            source: "frontend".into(),
            destination: "frontend".into(),
            source_endpoint_id: None,
            destination_endpoint_id: None,
            protocol: vnet_core::Protocol::Tcp,
            ports: vec![443],
            action: vnet_core::PolicyAction::Allow,
        });
        store.apply(&config).unwrap();

        let identities = IdentityStore::in_memory().unwrap();
        let enrollment = identities
            .issue_enrollment(
                "production",
                "node-b",
                &["10.200.0.0/24".parse().unwrap()],
                300,
            )
            .unwrap();
        identities
            .enroll(&enrollment.secret, PUBLIC_KEY, 100)
            .unwrap();
        identities
            .set_membership_endpoint(
                Some("production"),
                "node-b",
                "192.0.2.10:51820".parse().unwrap(),
            )
            .unwrap();
        let app = router_with_identity(store, identities, ApiToken::new(TOKEN).unwrap());

        for path in [
            "/v1/networks/production/policies",
            "/v1/networks/production/routes",
        ] {
            let unauthorized = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        }

        let policies = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/networks/production/policies"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(policies.status(), StatusCode::OK);
        let policies: serde_json::Value =
            serde_json::from_slice(&to_bytes(policies.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(policies["network"], "production");
        assert_eq!(policies["revision"], 1);
        assert_eq!(policies["state"], "desired");
        assert_eq!(policies["items"][0]["name"], "web");

        let routes = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/networks/production/routes"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(routes.status(), StatusCode::OK);
        let routes: serde_json::Value =
            serde_json::from_slice(&to_bytes(routes.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(routes["revision"], 1);
        assert_eq!(routes["state"], "desired");
        assert!(routes["items"].as_array().unwrap().iter().any(|route| {
            route["kind"] == "local_subnet" && route["destination"] == "10.100.1.0/24"
        }));
        assert!(routes["items"].as_array().unwrap().iter().any(|route| {
            route["kind"] == "authorized_overlay_prefix"
                && route["destination"] == "10.200.0.0/24"
                && route["peer"] == "node-b"
                && route["underlayEndpoint"] == "192.0.2.10:51820"
        }));

        let missing = app
            .oneshot(
                authorized(Request::get("/v1/networks/missing/routes"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn subnet_and_gateway_reads_are_authenticated_revisioned_desired_state() {
        let store = Store::in_memory().unwrap();
        let mut config: vnet_core::NetworkConfig = serde_json::from_str(network_body()).unwrap();
        config.gateway = Some(vnet_core::GatewaySpec {
            enabled: false,
            node_identity: None,
            nat: false,
            uplink_interface: None,
            ingress: vec![],
            egress: vec![],
        });
        store.apply(&config).unwrap();
        let app = router(store, ApiToken::new(TOKEN).unwrap());

        let subnet = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/networks/production/subnets"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(subnet.status(), StatusCode::OK);
        let subnet: serde_json::Value =
            serde_json::from_slice(&to_bytes(subnet.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(subnet["revision"], 1);
        assert_eq!(subnet["state"], "desired");
        assert_eq!(subnet["items"][0]["name"], "frontend");

        let gateway = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/networks/production/gateway"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let gateway: serde_json::Value =
            serde_json::from_slice(&to_bytes(gateway.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(gateway["revision"], 1);
        assert_eq!(gateway["state"], "desired");
        assert_eq!(gateway["gateway"]["enabled"], false);

        let absent_store = Store::in_memory().unwrap();
        let absent: vnet_core::NetworkConfig = serde_json::from_str(network_body()).unwrap();
        absent_store.apply(&absent).unwrap();
        let absent_app = router(absent_store, ApiToken::new(TOKEN).unwrap());
        let missing_gateway = absent_app
            .oneshot(
                authorized(Request::get("/v1/networks/production/gateway"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let missing_gateway: serde_json::Value =
            serde_json::from_slice(&to_bytes(missing_gateway.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(missing_gateway["state"], "absent");
        assert!(missing_gateway["gateway"].is_null());

        for path in [
            "/v1/networks/production/subnets",
            "/v1/networks/production/gateway",
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }

        for path in [
            "/v1/networks/missing/subnets",
            "/v1/networks/missing/gateway",
        ] {
            let response = app
                .clone()
                .oneshot(authorized(Request::get(path)).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn network_peering_api_requires_each_side_and_supports_revoke() {
        let store = Store::in_memory().unwrap();
        let production: vnet_core::NetworkConfig = serde_json::from_str(network_body()).unwrap();
        store.apply(&production).unwrap();
        let mut analytics = production.clone();
        analytics.network.name = "analytics".into();
        analytics.network.cidr = "10.200.0.0/16".parse().unwrap();
        analytics.subnets[0].cidr = "10.200.1.0/24".parse().unwrap();
        store.apply(&analytics).unwrap();
        let app = router(store, ApiToken::new(TOKEN).unwrap());

        let pending = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks/production/peers/analytics"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pending.status(), StatusCode::ACCEPTED);
        let pending_operation_id = pending.headers().get(&X_OPERATION_ID).unwrap().clone();
        assert_eq!(pending.headers().get(header::ETAG).unwrap(), "\"2\"");
        assert_eq!(pending.headers().get(&X_PEER_ETAG).unwrap(), "\"2\"");
        let pending_id = pending_operation_id.to_str().unwrap().to_owned();
        let pending: serde_json::Value =
            serde_json::from_slice(&to_bytes(pending.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(pending["peering"]["active"], false);

        let active = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks/analytics/peers/production"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(active.status(), StatusCode::OK);
        let active_operation_id = active.headers().get(&X_OPERATION_ID).unwrap().clone();
        assert_eq!(active.headers().get(header::ETAG).unwrap(), "\"3\"");
        assert_eq!(active.headers().get(&X_PEER_ETAG).unwrap(), "\"3\"");
        let active_id = active_operation_id.to_str().unwrap().to_owned();
        let active: serde_json::Value =
            serde_json::from_slice(&to_bytes(active.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(active["peering"]["active"], true);
        let active_operation = app
            .clone()
            .oneshot(
                authorized(Request::get(format!("/v1/operations/{active_id}")))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let active_operation: serde_json::Value =
            serde_json::from_slice(&to_bytes(active_operation.into_body(), 8192).await.unwrap())
                .unwrap();
        assert_eq!(active_operation["operation"]["kind"], "peering.approve");
        assert_eq!(active_operation["operation"]["network"], "analytics");
        assert_eq!(active_operation["operation"]["revision"], 3);
        assert!(
            active_operation["operation"]["targets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|target| target["network"] == "production")
        );
        let pending_operation = app
            .clone()
            .oneshot(
                authorized(Request::get(format!("/v1/operations/{pending_id}")))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pending_operation.status(), StatusCode::OK);

        let revoked = app
            .oneshot(
                authorized(Request::delete("/v1/networks/analytics/peers/production"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
        assert!(revoked.headers().contains_key(&X_OPERATION_ID));
        assert_eq!(revoked.headers().get(header::ETAG).unwrap(), "\"4\"");
        assert_eq!(revoked.headers().get(&X_PEER_ETAG).unwrap(), "\"4\"");
    }

    #[tokio::test]
    async fn health_check_remains_available_without_credentials() {
        let response = test_router()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_endpoint_is_prometheus_text_and_requires_read_scope() {
        let store = Store::in_memory().unwrap();
        let config: vnet_core::NetworkConfig = serde_json::from_str(network_body()).unwrap();
        store.apply(&config).unwrap();
        store
            .record_reconciliation("production", 1, 1, Some(1), "applied", None)
            .unwrap();
        store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        let app = router_with_admin_credentials(
            store,
            IdentityStore::in_memory().unwrap(),
            ApiToken::new(TOKEN).unwrap(),
            vec![
                AdminCredential::new(
                    "metrics-read-token-0123456789abcdef012345",
                    [AdminScope::Read],
                )
                .unwrap(),
                AdminCredential::new(
                    "metrics-write-token-0123456789abcdef01234",
                    [AdminScope::NetworkWrite],
                )
                .unwrap(),
            ],
        )
        .unwrap();

        let unauthenticated = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .clone()
            .oneshot(
                Request::get("/metrics")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer metrics-read-token-0123456789abcdef012345",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = String::from_utf8(
            to_bytes(response.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("vnet_networks 1\n"));
        assert!(body.contains("vnet_endpoints 0\n"));
        assert!(body.contains("vnet_network_revision{network=\"production\"} 1\n"));
        assert!(body.contains(
            "vnet_network_reconciliation{network=\"production\",status=\"applied\"} 1\n"
        ));
        assert!(body.contains("vnet_reconciliations{status=\"applied\"} 1\n"));
        assert!(body.contains("vnet_agents{freshness=\"never_reported\",status=\"none\"} 1\n"));

        let write_only = app
            .oneshot(
                Request::get("/metrics")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer metrics-write-token-0123456789abcdef01234",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_only.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn authenticated_mutations_are_durably_audited_without_storing_tokens() {
        let app = router(Store::in_memory().unwrap(), ApiToken::new(TOKEN).unwrap());
        let mutation = app
            .clone()
            .oneshot(
                Request::post("/v1/networks")
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                    .header(&X_REQUEST_ID, "audit-create-network")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mutation.status(), StatusCode::ACCEPTED);

        let response = app
            .oneshot(
                Request::get("/v1/audit?limit=10")
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let events: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(events["items"].as_array().unwrap().len(), 1);
        let event = &events["items"][0];
        assert_eq!(event["requestId"], "audit-create-network");
        assert_eq!(event["method"], "POST");
        assert_eq!(event["target"], "/v1/networks");
        assert_eq!(event["responseStatus"], StatusCode::ACCEPTED.as_u16());
        assert_ne!(event["actorFingerprint"], TOKEN);
        assert_eq!(event["source"], "http");
        assert!(event["actorUid"].is_null());
        assert!(event["completedAt"].as_i64().is_some());
    }

    #[tokio::test]
    async fn enrollment_issue_audit_records_validated_subject_without_token() {
        let app = identity_router();
        let issued = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/identity/enrollments"))
                    .header(&X_REQUEST_ID, "audit-enrollment-issue")
                    .body(Body::from(
                        r#"{"network":"blue","identity":"node-a","prefixes":["10.20.0.0/24"],"expiresInSeconds":300}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(issued.status(), StatusCode::CREATED);
        let issued: serde_json::Value =
            serde_json::from_slice(&to_bytes(issued.into_body(), 4096).await.unwrap()).unwrap();
        let token = issued["token"].as_str().unwrap().to_owned();

        let response = app
            .oneshot(
                authorized(Request::get("/v1/audit?limit=10"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let audit: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        let event = audit["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["requestId"] == "audit-enrollment-issue")
            .unwrap();
        assert_eq!(event["identityOperation"], "enrollment.issue");
        assert_eq!(event["identityNetwork"], "blue");
        assert_eq!(event["identity"], "node-a");
        assert!(!serde_json::to_string(event).unwrap().contains(&token));
    }

    #[tokio::test]
    async fn authenticated_requests_larger_than_the_limit_are_rejected() {
        let response = test_router()
            .oneshot(
                Request::post("/v1/networks")
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(vec![b'x'; MAX_REQUEST_BODY_BYTES + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn remote_vm_endpoint_assignment_returns_conflict() {
        let store = Store::in_memory().unwrap();
        store
            .apply(&serde_json::from_str(network_body()).unwrap())
            .unwrap();
        let vm = store
            .create_vm_endpoint(
                "production",
                "frontend",
                "guest",
                "efc93dd5-0abf-4d2a-b804-52759b238932",
                "52:54:00:aa:bb:01",
                None,
            )
            .unwrap();
        let identities = IdentityStore::in_memory().unwrap();
        let enrollment = identities
            .issue_enrollment(
                "production",
                "node-a",
                &["10.200.0.0/24".parse().unwrap()],
                300,
            )
            .unwrap();
        identities
            .enroll(
                &enrollment.secret,
                "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                100,
            )
            .unwrap();
        let app = router_with_identity(store, identities, ApiToken::new(TOKEN).unwrap());

        let response = app
            .oneshot(
                authorized(Request::put(
                    "/v1/identity/networks/production/nodes/node-a/endpoints",
                ))
                .body(Body::from(
                    serde_json::json!({ "endpointIds": [vm.id] }).to_string(),
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn endpoint_resource_limit_uses_a_stable_conflict_error() {
        let response = ApiError::Store(StoreError::EndpointLimitExceeded {
            network: "production".into(),
            limit: vnet_controller::MAX_ENDPOINTS_PER_NETWORK,
        })
        .into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "endpoint_limit_exceeded");
    }

    #[tokio::test]
    async fn resource_limits_use_stable_conflict_and_unprocessable_errors() {
        let network_response = ApiError::Store(StoreError::NetworkLimitExceeded {
            limit: vnet_controller::MAX_NETWORKS,
        })
        .into_response();
        assert_eq!(network_response.status(), StatusCode::CONFLICT);
        let network_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(network_response.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(network_body["error"]["code"], "resource_limit_exceeded");
        assert!(
            network_body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("1024")
        );

        let config_response = ApiError::Store(StoreError::Validation(
            vnet_core::ValidationError::ResourceLimitExceeded {
                resource: "policies_per_network",
                limit: vnet_core::MAX_POLICIES_PER_NETWORK,
            },
        ))
        .into_response();
        assert_eq!(config_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let config_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(config_response.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(config_body["error"]["code"], "resource_limit_exceeded");
        assert!(
            config_body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("policies_per_network")
        );

        let assignment_response = ApiError::Store(StoreError::AgentAssignmentLimitExceeded {
            limit: vnet_controller::MAX_AGENT_ASSIGNMENTS_PER_NETWORK,
        })
        .into_response();
        assert_eq!(assignment_response.status(), StatusCode::CONFLICT);
        let assignment_body: serde_json::Value = serde_json::from_slice(
            &to_bytes(assignment_response.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(assignment_body["error"]["code"], "resource_limit_exceeded");
        assert!(
            assignment_body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("1024")
        );

        let identity_response = ApiError::Identity(IdentityError::ResourceLimitExceeded {
            resource: "memberships_per_network",
            limit: vnet_identity::MAX_MEMBERSHIPS_PER_NETWORK,
        })
        .into_response();
        assert_eq!(identity_response.status(), StatusCode::CONFLICT);
        let identity_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(identity_response.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(identity_body["error"]["code"], "resource_limit_exceeded");
        assert!(
            identity_body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("memberships_per_network")
        );
    }

    #[test]
    fn api_tokens_must_be_long_and_single_line() {
        assert!(ApiToken::new("short").is_err());
        assert!(ApiToken::new(format!("{}\nextra", TOKEN)).is_err());
        assert!(ApiToken::new(TOKEN).is_ok());
    }

    #[test]
    fn scoped_credentials_require_unique_nonempty_scopes_and_tokens() {
        assert!(AdminCredential::new(TOKEN, []).is_err());
        assert!(AdminCredential::new(TOKEN, [AdminScope::Read, AdminScope::Read]).is_err());
        let duplicate_root = router_with_admin_credentials(
            Store::in_memory().unwrap(),
            IdentityStore::in_memory().unwrap(),
            ApiToken::new(TOKEN).unwrap(),
            vec![AdminCredential::new(TOKEN, [AdminScope::Read]).unwrap()],
        );
        assert!(matches!(
            duplicate_root,
            Err(AdminCredentialError::DuplicateToken)
        ));
    }

    #[tokio::test]
    async fn network_update_requires_if_match_and_accepts_quoted_revision() {
        let app = test_router();
        let created = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::ACCEPTED);
        assert_eq!(created.headers().get(header::ETAG).unwrap(), "\"1\"");

        let missing = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), PRECONDITION_REQUIRED);

        let matched = app
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header(header::IF_MATCH, "\"1\"")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(matched.status(), StatusCode::ACCEPTED);
        assert_eq!(matched.headers().get(header::ETAG).unwrap(), "\"2\"");
    }

    #[tokio::test]
    async fn stale_if_match_returns_stable_error_and_current_etag() {
        let app = test_router();
        app.clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let response = app
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header(header::IF_MATCH, "0")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), PRECONDITION_FAILED);
        assert_eq!(response.headers().get(header::ETAG).unwrap(), "\"1\"");
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "revision_mismatch");
        assert_eq!(body["error"]["currentRevision"], 1);
    }

    #[tokio::test]
    async fn endpoint_mutations_advance_the_network_etag() {
        let app = test_router();
        app.clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();

        let created = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks/production/endpoints"))
                    .header(header::IF_MATCH, "\"1\"")
                    .body(Body::from(r#"{"subnet":"frontend","name":"web"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        assert_eq!(created.headers().get(header::ETAG).unwrap(), "\"2\"");

        let removed = app
            .oneshot(
                authorized(Request::delete("/v1/networks/production/endpoints/web"))
                    .header(header::IF_MATCH, "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(removed.status(), StatusCode::ACCEPTED);
        assert_eq!(removed.headers().get(header::ETAG).unwrap(), "\"3\"");
    }

    #[tokio::test]
    async fn idempotency_key_replays_success_and_rejects_changed_request() {
        let app = test_router();
        let created = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header("Idempotency-Key", "create-production-001")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::ACCEPTED);
        let original_etag = created.headers().get(header::ETAG).unwrap().clone();
        let original_operation_id = created.headers().get(&X_OPERATION_ID).unwrap().clone();
        let original_request_id = created.headers().get(&X_REQUEST_ID).unwrap().clone();
        let original_body = to_bytes(created.into_body(), 4096).await.unwrap();

        let replay = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header("Idempotency-Key", "create-production-001")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::ACCEPTED);
        assert_eq!(replay.headers().get(header::ETAG).unwrap(), &original_etag);
        assert_eq!(
            replay.headers().get(&X_OPERATION_ID).unwrap(),
            &original_operation_id
        );
        assert_ne!(
            replay.headers().get(&X_REQUEST_ID).unwrap(),
            &original_request_id
        );
        assert_eq!(
            to_bytes(replay.into_body(), 4096).await.unwrap(),
            original_body
        );

        let changed = network_body().replace("production", "analytics");
        let rejected = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header("Idempotency-Key", "create-production-001")
                    .body(Body::from(changed))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::CONFLICT);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(rejected.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "idempotency_key_reused");
    }

    #[tokio::test]
    async fn concurrent_idempotent_writes_apply_only_once() {
        let store = Store::in_memory().unwrap();
        let app = router(store.clone(), ApiToken::new(TOKEN).unwrap());
        let request = || {
            authorized(Request::post("/v1/networks"))
                .header("Idempotency-Key", "concurrent-create-production")
                .body(Body::from(network_body()))
                .unwrap()
        };

        let (first, second) = tokio::join!(
            app.clone().oneshot(request()),
            app.clone().oneshot(request()),
        );
        let first = first.unwrap();
        let second = second.unwrap();
        assert_eq!(first.status(), StatusCode::ACCEPTED);
        assert_eq!(second.status(), StatusCode::ACCEPTED);
        assert_eq!(
            first.headers().get(header::ETAG).unwrap(),
            second.headers().get(header::ETAG).unwrap()
        );
        assert_eq!(
            first.headers().get(&X_OPERATION_ID).unwrap(),
            second.headers().get(&X_OPERATION_ID).unwrap()
        );
        assert_eq!(store.networks().unwrap().len(), 1);
        assert_eq!(store.networks().unwrap()[0].1, 1);
    }

    #[tokio::test]
    async fn idempotency_keys_are_limited_to_authenticated_mutations() {
        let app = test_router();
        let invalid_key = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header("Idempotency-Key", "contains spaces")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_key.status(), StatusCode::BAD_REQUEST);

        let on_read = app
            .oneshot(
                authorized(Request::get("/v1/networks"))
                    .header("Idempotency-Key", "read-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(on_read.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn request_id_is_echoed_or_rejected_when_unsafe() {
        let echoed = test_router()
            .oneshot(
                Request::get("/healthz")
                    .header(&X_REQUEST_ID, "audit-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(echoed.headers().get(&X_REQUEST_ID).unwrap(), "audit-123");

        let invalid = test_router()
            .oneshot(
                Request::get("/healthz")
                    .header(&X_REQUEST_ID, "contains spaces")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        assert!(invalid.headers().get(&X_REQUEST_ID).is_some());
    }

    #[tokio::test]
    async fn identity_enrollment_lifecycle_is_exposed_to_authenticated_admins() {
        const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        const KEY_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let app = identity_router();
        let issued = app.clone().oneshot(
            authorized(Request::post("/v1/identity/enrollments"))
                .body(Body::from(r#"{"network":"blue","identity":"node-a","prefixes":["10.20.0.0/24"],"expiresInSeconds":300}"#)).unwrap()
        ).await.unwrap();
        assert_eq!(issued.status(), StatusCode::CREATED);
        let issued: serde_json::Value =
            serde_json::from_slice(&to_bytes(issued.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(issued["network"], "blue");
        let secret = issued["token"].as_str().unwrap();

        let enrolled = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/identity/enroll"))
                    .body(Body::from(
                        serde_json::json!({"token":secret,"tunnelPublicKey":KEY_A}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enrolled.status(), StatusCode::CREATED);

        let stale_rotation = app
            .clone()
            .oneshot(
                authorized(Request::put("/v1/identity/nodes/node-a/key"))
                    .body(Body::from(
                        serde_json::json!({"expectedCurrentKey":KEY_B,"newKey":KEY_B}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_rotation.status(), PRECONDITION_FAILED);

        let rotated = app
            .clone()
            .oneshot(
                authorized(Request::put("/v1/identity/nodes/node-a/key"))
                    .body(Body::from(
                        serde_json::json!({"expectedCurrentKey":KEY_A,"newKey":KEY_B}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rotated.status(), StatusCode::NO_CONTENT);

        let endpoint = app
            .clone()
            .oneshot(
                authorized(Request::put("/v1/identity/nodes/node-a/endpoint"))
                    .body(Body::from(r#"{"endpoint":"192.0.2.10:51820"}"#.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(endpoint.status(), StatusCode::NO_CONTENT);

        let audit_response = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/audit?limit=100"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let audit: serde_json::Value = serde_json::from_slice(
            &to_bytes(audit_response.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let serialized = audit.to_string();
        for forbidden in [secret, KEY_A, KEY_B, "192.0.2.10:51820"] {
            assert!(!serialized.contains(forbidden));
        }
        for target in [
            "/v1/identity/enrollments",
            "/v1/identity/enroll",
            "/v1/identity/nodes/node-a/key",
            "/v1/identity/nodes/node-a/endpoint",
        ] {
            let item = audit["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["target"] == target && item["responseStatus"] != 412)
                .unwrap();
            assert!(
                item["identityOperation"].is_string(),
                "missing operation for {target}"
            );
            assert_eq!(item["identity"], "node-a");
        }
        let green = app.clone().oneshot(
            authorized(Request::post("/v1/identity/enrollments"))
                .body(Body::from(r#"{"network":"green","identity":"node-a","prefixes":["10.20.0.0/24"],"expiresInSeconds":300}"#)).unwrap()
        ).await.unwrap();
        let green: serde_json::Value =
            serde_json::from_slice(&to_bytes(green.into_body(), 4096).await.unwrap()).unwrap();
        let green_enrollment = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/identity/enroll"))
                    .body(Body::from(
                        serde_json::json!({"token":green["token"],"tunnelPublicKey":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(green_enrollment.status(), StatusCode::CREATED);

        let ambiguous_rotation = app
            .clone()
            .oneshot(
                authorized(Request::put("/v1/identity/nodes/node-a/key"))
                    .header(&X_REQUEST_ID, "audit-ambiguous-key-rotation")
                    .body(Body::from(
                        serde_json::json!({"expectedCurrentKey":KEY_B,"newKey":KEY_A}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ambiguous_rotation.status(), StatusCode::BAD_REQUEST);
        let audit_response = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/audit?limit=100"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let audit: serde_json::Value = serde_json::from_slice(
            &to_bytes(audit_response.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let ambiguous = audit["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["requestId"] == "audit-ambiguous-key-rotation")
            .unwrap();
        assert_eq!(ambiguous["identityOperation"], "membership.key.rotate");
        assert!(ambiguous["identityNetwork"].is_null());

        let peers = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/identity/networks/blue/peers"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let peers: serde_json::Value =
            serde_json::from_slice(&to_bytes(peers.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(peers["network"], "blue");
        assert_eq!(peers["items"][0]["identity"], "node-a");
        assert_eq!(peers["items"][0]["tunnelPublicKey"], KEY_B);
        assert_eq!(peers["items"][0]["endpoint"], "192.0.2.10:51820");

        let nodes = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/networks/blue/nodes"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nodes.status(), StatusCode::OK);
        let nodes: serde_json::Value =
            serde_json::from_slice(&to_bytes(nodes.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(nodes["network"], "blue");
        assert_eq!(nodes["items"][0]["identity"], "node-a");
        assert_eq!(nodes["items"][0]["allowedPrefixes"][0], "10.20.0.0/24");

        let green_peers = app
            .clone()
            .oneshot(
                authorized(Request::get("/v1/identity/networks/green/peers"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let green_peers: serde_json::Value =
            serde_json::from_slice(&to_bytes(green_peers.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(green_peers["items"][0]["identity"], "node-a");
        assert_eq!(
            green_peers["items"][0]["allowedPrefixes"][0],
            "10.20.0.0/24"
        );

        let revoked = app
            .clone()
            .oneshot(
                authorized(Request::delete("/v1/identity/nodes/node-a"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
        let peers = app
            .oneshot(
                authorized(Request::get("/v1/identity/networks/blue/peers"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let peers: serde_json::Value =
            serde_json::from_slice(&to_bytes(peers.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(peers["items"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn identity_routes_require_admin_auth_and_reject_reused_tokens() {
        const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let app = identity_router();
        let unauthorized = app
            .clone()
            .oneshot(
                Request::get("/v1/identity/networks/blue/peers")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        let unauthorized_nodes = app
            .clone()
            .oneshot(
                Request::get("/v1/networks/blue/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized_nodes.status(), StatusCode::UNAUTHORIZED);
        let issued = app.clone().oneshot(
            authorized(Request::post("/v1/identity/enrollments"))
                .body(Body::from(r#"{"network":"blue","identity":"node-a","prefixes":["10.20.0.0/24"],"expiresInSeconds":300}"#)).unwrap()
        ).await.unwrap();
        let issued: serde_json::Value =
            serde_json::from_slice(&to_bytes(issued.into_body(), 4096).await.unwrap()).unwrap();
        let body = serde_json::json!({"token":issued["token"],"tunnelPublicKey":KEY_A}).to_string();
        let first = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/identity/enroll"))
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::CREATED);
        let reused = app
            .oneshot(
                authorized(Request::post("/v1/identity/enroll"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reused.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn ordinary_mutations_are_limited_but_reads_remain_available() {
        let app = router_with_rate_limits(
            Store::in_memory().unwrap(),
            ApiToken::new(TOKEN).unwrap(),
            RateLimitConfig::new(2, 2, std::time::Duration::from_secs(60)).unwrap(),
        );
        let first = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::ACCEPTED);
        let second = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header(header::IF_MATCH, "1")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::ACCEPTED);
        let limited = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header(header::IF_MATCH, "2")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = limited
            .headers()
            .get(header::RETRY_AFTER)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&retry_after));
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(limited.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "rate_limit_exceeded");

        let read = app
            .oneshot(
                authorized(Request::get("/v1/networks"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn accepted_network_mutation_returns_durable_operation_resource() {
        let app = test_router();
        let created = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::ACCEPTED);
        let operation_id = created
            .headers()
            .get("x-vnet-operation-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(operation_id.len(), 67);
        assert!(operation_id.starts_with("op_"));

        let detail = app
            .clone()
            .oneshot(
                authorized(Request::get(format!("/v1/operations/{operation_id}")))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(detail.status(), StatusCode::OK);
        let payload: serde_json::Value =
            serde_json::from_slice(&to_bytes(detail.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(payload["operation"]["id"], operation_id);
        assert_eq!(payload["operation"]["network"], "production");
        assert_eq!(payload["operation"]["kind"], "network.apply");
        assert_eq!(payload["operation"]["status"], "pending");
        assert_eq!(payload["operation"]["targets"][0]["kind"], "local");

        let page = app
            .oneshot(
                authorized(Request::get("/v1/operations?network=production&limit=5"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let page: serde_json::Value =
            serde_json::from_slice(&to_bytes(page.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["id"], operation_id);
    }

    #[tokio::test]
    async fn one_admin_credential_cannot_exhaust_another_credentials_mutation_quota() {
        const SCOPED: &str = "network-token-0123456789abcdef012345";
        let app = build_router(
            Store::in_memory().unwrap(),
            Some(IdentityStore::in_memory().unwrap()),
            ApiToken::new(TOKEN).unwrap(),
            RateLimitConfig::new(1, 1, std::time::Duration::from_secs(60)).unwrap(),
            PublicationLock::default(),
            vec![AdminCredential::new(SCOPED, [AdminScope::NetworkWrite]).unwrap()],
        );
        let first = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::ACCEPTED);

        let exhausted = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/networks"))
                    .header(header::IF_MATCH, "1")
                    .body(Body::from(network_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exhausted.status(), StatusCode::TOO_MANY_REQUESTS);

        let other = app
            .oneshot(
                authorized_as(Request::post("/v1/networks"), SCOPED)
                    .body(Body::from(
                        r#"{"network":{"name":"staging","cidr":"10.101.0.0/16"},"subnets":[{"name":"app","cidr":"10.101.1.0/24"}]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other.status(), StatusCode::ACCEPTED);
    }

    #[test]
    fn rate_limit_bucket_capacity_fails_closed_without_displacing_existing_principals() {
        let limiter = RateLimiter::new(
            RateLimitConfig::new(2, 2, std::time::Duration::from_secs(60)).unwrap(),
        );
        for index in 0..RATE_LIMIT_MAX_BUCKETS {
            let mut principal = [0; 32];
            principal[24..].copy_from_slice(&(index as u64).to_be_bytes());
            limiter.check(principal, LimitClass::Mutation).unwrap();
        }

        let mut existing = [0; 32];
        limiter.check(existing, LimitClass::Mutation).unwrap();
        existing[0] = 1;
        assert_eq!(
            limiter.check(existing, LimitClass::Mutation),
            Err(RateLimitError::Capacity)
        );
    }

    #[tokio::test]
    async fn enrollment_issuance_and_consumption_share_the_stricter_bucket() {
        const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let app = router_with_identity_and_rate_limits(
            Store::in_memory().unwrap(),
            IdentityStore::in_memory().unwrap(),
            ApiToken::new(TOKEN).unwrap(),
            RateLimitConfig::new(10, 2, std::time::Duration::from_secs(60)).unwrap(),
        );
        let issued = app.clone().oneshot(
            authorized(Request::post("/v1/identity/enrollments"))
                .body(Body::from(r#"{"network":"blue","identity":"node-a","prefixes":["10.20.0.0/24"],"expiresInSeconds":300}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(issued.status(), StatusCode::CREATED);
        let issued: serde_json::Value =
            serde_json::from_slice(&to_bytes(issued.into_body(), 4096).await.unwrap()).unwrap();
        let enrolled = app
            .clone()
            .oneshot(
                authorized(Request::post("/v1/identity/enroll"))
                    .body(Body::from(
                        serde_json::json!({"token":issued["token"],"tunnelPublicKey":KEY_A})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enrolled.status(), StatusCode::CREATED);
        let limited = app.oneshot(
            authorized(Request::post("/v1/identity/enrollments"))
                .body(Body::from(r#"{"network":"blue","identity":"node-b","prefixes":["10.21.0.0/24"],"expiresInSeconds":300}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}
