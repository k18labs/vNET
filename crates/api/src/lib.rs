//! Local-only versioned management API. Remote TLS/auth are intentionally not enabled yet.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde::Deserialize;
use vnet_controller::{Store, StoreError};

#[derive(Clone)]
struct ApiState {
    store: Store,
}

pub fn router(store: Store) -> Router {
    Router::new()
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({"status":"ok","api":"v1"})) }),
        )
        .route("/v1/networks", get(networks).post(apply_network))
        .route("/v1/networks/{name}", get(network))
        .route(
            "/v1/networks/{name}/endpoints",
            get(endpoints).post(create_endpoint),
        )
        .with_state(ApiState { store })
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
            StoreError::NotFound(_) | StoreError::SubnetNotFound { .. } => StatusCode::NOT_FOUND,
            StoreError::EndpointExists(_) | StoreError::Exhausted(_) => StatusCode::CONFLICT,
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
