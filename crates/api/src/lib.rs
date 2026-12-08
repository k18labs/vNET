//! Authenticated, local-only versioned management API.

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use std::{fmt, sync::Arc};
use subtle::ConstantTimeEq;
use vnet_controller::{Store, StoreError};

/// Maximum accepted request body for management API routes.
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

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
) -> Result<Json<serde_json::Value>, ApiError> {
    let (revision, config) = s.store.get_network(&name)?;
    Ok(Json(
        serde_json::json!({"apiVersion":"v1","revision":revision,"config":config}),
    ))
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
    Json(config): Json<vnet_core::NetworkConfig>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let result = s.store.apply(&config)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::to_value(result).expect("serializable result")),
    ))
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
    Json(body): Json<CreateEndpoint>,
) -> Result<(StatusCode, Json<vnet_core::Endpoint>), ApiError> {
    Ok((
        StatusCode::CREATED,
        Json(
            s.store
                .create_endpoint(&network, &body.subnet, &body.name)?,
        ),
    ))
}

async fn delete_endpoint(
    State(s): State<ApiState>,
    Path((network, endpoint)): Path<(String, String)>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let removed = s.store.remove_endpoint(&network, &endpoint)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({"status":"deleting","endpoint":removed})),
    ))
}

async fn delete_network(
    State(s): State<ApiState>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    s.store.remove_network(&name)?;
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
struct ApiError(StoreError);
impl From<StoreError> for ApiError {
    fn from(value: StoreError) -> Self {
        Self(value)
    }
}
impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let status = match self.0 {
            StoreError::NotFound(_)
            | StoreError::EndpointNotFound { .. }
            | StoreError::SubnetNotFound { .. } => StatusCode::NOT_FOUND,
            StoreError::EndpointExists(_)
            | StoreError::Exhausted(_)
            | StoreError::DeletionPending(_)
            | StoreError::NetworkInUse(_) => StatusCode::CONFLICT,
            StoreError::Validation(_) => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            status,
            Json(serde_json::json!({"error":self.0.to_string()})),
        )
            .into_response()
    }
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
}
