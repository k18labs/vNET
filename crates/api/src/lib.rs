//! Authenticated, local-only versioned management API.

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use vnet_controller::{Store, StoreError};

/// Maximum accepted request body for management API routes.
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Missing `If-Match` on a mutation of an existing network.
pub const PRECONDITION_REQUIRED: StatusCode = StatusCode::PRECONDITION_REQUIRED;
/// `If-Match` names a revision that is no longer current.
pub const PRECONDITION_FAILED: StatusCode = StatusCode::PRECONDITION_FAILED;

static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

const MIN_TOKEN_BYTES: usize = 32;
const MAX_TOKEN_BYTES: usize = 4096;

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
}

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
}

pub fn router(store: Store, token: ApiToken) -> Router {
    let api = Router::new()
        .route("/v1/networks", get(networks).post(apply_network))
        .route("/v1/networks/{name}", get(network).delete(delete_network))
        .route("/v1/networks/{name}/status", get(network_status))
        .route(
            "/v1/networks/{name}/endpoints",
            get(endpoints).post(create_endpoint),
        )
        .route(
            "/v1/networks/{name}/endpoints/{endpoint}",
            axum::routing::delete(delete_endpoint),
        )
        .route_layer(middleware::from_fn_with_state(token, authorize))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(ApiState { store });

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

async fn authorize(State(token): State<ApiToken>, request: Request<Body>, next: Next) -> Response {
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .is_some_and(|value| token.authorizes(value.as_bytes()));
    if authorized {
        return next.run(request).await;
    }

    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(serde_json::json!({"error":"authentication required"})),
    )
        .into_response()
}

async fn networks(State(s): State<ApiState>) -> Result<Json<serde_json::Value>, ApiError> {
    let items = s.store.networks()?.into_iter().map(|(name,revision,config)| serde_json::json!({"name":name,"revision":revision,"config":config})).collect::<Vec<_>>();
    Ok(Json(serde_json::json!({"apiVersion":"v1","items":items})))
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

async fn apply_network(
    State(s): State<ApiState>,
    headers: HeaderMap,
    Json(config): Json<vnet_core::NetworkConfig>,
) -> Result<Response, ApiError> {
    let expected = optional_if_match(&headers)?;
    let result = s.store.apply_if_revision(&config, expected)?;
    Ok((
        StatusCode::ACCEPTED,
        [(header::ETAG, etag(result.revision))],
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
    let endpoint =
        s.store
            .create_endpoint_if_revision(&network, &body.subnet, &body.name, expected)?;
    Ok((
        StatusCode::CREATED,
        [(header::ETAG, etag(expected + 1))],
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
    let removed = s
        .store
        .remove_endpoint_if_revision(&network, &endpoint, expected)?;
    Ok((
        StatusCode::ACCEPTED,
        [(header::ETAG, etag(expected + 1))],
        Json(serde_json::json!({"status":"deleting","endpoint":removed})),
    )
        .into_response())
}

async fn delete_network(
    State(s): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let expected = required_if_match(&headers, &name)?;
    s.store.remove_network_if_revision(&name, expected)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({"network":name,"status":"deleting"})),
    ))
}

async fn endpoints(
    State(s): State<ApiState>,
    Path(network): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::json!({"items":s.store.endpoints(Some(&network))?}),
    ))
}

#[derive(Debug)]
enum ApiError {
    Store(StoreError),
    Protocol(ProtocolError),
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
impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let error = match self {
            ApiError::Store(error) => error,
            ApiError::Protocol(error) => return error.into_response(),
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
            StoreError::NotFound(_)
            | StoreError::EndpointNotFound { .. }
            | StoreError::SubnetNotFound { .. } => StatusCode::NOT_FOUND,
            StoreError::EndpointExists(_)
            | StoreError::Exhausted(_)
            | StoreError::DeletionPending(_)
            | StoreError::NetworkInUse(_) => StatusCode::CONFLICT,
            StoreError::Validation(_) => StatusCode::BAD_REQUEST,
            StoreError::PreconditionRequired(_) => PRECONDITION_REQUIRED,
            StoreError::RevisionMismatch { .. } => unreachable!(),
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            status,
            Json(serde_json::json!({"error":{"code":if status == PRECONDITION_REQUIRED {"precondition_required"} else {"request_failed"},"message":error.to_string()}})),
        )
            .into_response()
    }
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

    fn network_body() -> &'static str {
        r#"{"network":{"name":"production","cidr":"10.100.0.0/16"},"subnets":[{"name":"frontend","cidr":"10.100.1.0/24"}]}"#
    }

    fn authorized(builder: axum::http::request::Builder) -> axum::http::request::Builder {
        builder
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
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
    async fn health_check_remains_available_without_credentials() {
        let response = test_router()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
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

    #[test]
    fn api_tokens_must_be_long_and_single_line() {
        assert!(ApiToken::new("short").is_err());
        assert!(ApiToken::new(format!("{}\nextra", TOKEN)).is_err());
        assert!(ApiToken::new(TOKEN).is_ok());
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
}
