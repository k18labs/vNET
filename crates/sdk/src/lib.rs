//! Typed client for the vNET administrator HTTP API.

use reqwest::{Method, Response, StatusCode, header};
use serde::Deserialize;
use std::{fmt, time::Duration};
use thiserror::Error;
use vnet_core::{ApplyResult, Endpoint, NetworkConfig};

/// A value returned with the desired-state revision observed by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revisioned<T> {
    pub value: T,
    pub revision: i64,
}

/// Authenticated v1 management API client. Requests are never retried automatically.
#[derive(Clone)]
pub struct ApiClient {
    client: reqwest::Client,
    base_url: String,
    token: String,
}

impl fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiClient")
            .field("base_url", &self.base_url)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl ApiClient {
    /// Create a client with the supplied base URL and administrator bearer token.
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Result<Self, ApiError> {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let token = token.into();
        let parsed = reqwest::Url::parse(&base_url).map_err(ApiError::invalid_client)?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host().is_none() {
            return Err(ApiError::invalid_client("base URL must be an HTTP(S) URL"));
        }
        if token.is_empty() || token.chars().any(char::is_whitespace) {
            return Err(ApiError::invalid_client(
                "bearer token must be non-empty and contain no whitespace",
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(ApiError::invalid_client)?;
        Ok(Self {
            client,
            base_url,
            token,
        })
    }

    /// Fetch a desired network and its current revision.
    pub async fn get_network(&self, name: &str) -> Result<Revisioned<NetworkConfig>, ApiError> {
        let response = self
            .send(Method::GET, &format!("/v1/networks/{}", path_segment(name)))
            .await?;
        let payload: NetworkPayload = self.decode(response).await?;
        Ok(Revisioned {
            value: payload.config,
            revision: payload.revision,
        })
    }

    /// List all desired networks with the revision of each returned document.
    pub async fn list_networks(&self) -> Result<Vec<Revisioned<NetworkConfig>>, ApiError> {
        let response = self.send(Method::GET, "/v1/networks").await?;
        let payload: NetworkListPayload = self.decode(response).await?;
        Ok(payload
            .items
            .into_iter()
            .map(|item| Revisioned {
                value: item.config,
                revision: item.revision,
            })
            .collect())
    }

    /// Read the controller's desired, observed, and applied reconciliation state.
    pub async fn network_status(&self, name: &str) -> Result<NetworkStatus, ApiError> {
        let response = self
            .send(
                Method::GET,
                &format!("/v1/networks/{}/status", path_segment(name)),
            )
            .await?;
        self.decode(response).await
    }

    /// Create or update a network definition. Supply its current revision when updating.
    pub async fn apply_network(
        &self,
        config: &NetworkConfig,
        expected_revision: Option<i64>,
    ) -> Result<Revisioned<ApplyResult>, ApiError> {
        let mut request = self
            .client
            .request(Method::POST, format!("{}/v1/networks", self.base_url))
            .bearer_auth(&self.token)
            .json(config);
        if let Some(revision) = expected_revision {
            request = request.header(header::IF_MATCH, revision);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        let revision = response_revision(&response)?;
        let result = self.decode(response).await?;
        Ok(Revisioned {
            value: result,
            revision,
        })
    }

    /// Allocate an endpoint using optimistic concurrency via `If-Match`.
    pub async fn create_endpoint(
        &self,
        network: &str,
        subnet: &str,
        name: &str,
        expected_revision: i64,
    ) -> Result<Revisioned<Endpoint>, ApiError> {
        let response = self
            .client
            .request(
                Method::POST,
                format!(
                    "{}/v1/networks/{}/endpoints",
                    self.base_url,
                    path_segment(network)
                ),
            )
            .bearer_auth(&self.token)
            .header(header::IF_MATCH, expected_revision)
            .json(&CreateEndpoint { subnet, name })
            .send()
            .await
            .map_err(ApiError::transport)?;
        let revision = response_revision(&response)?;
        let endpoint = self.decode(response).await?;
        Ok(Revisioned {
            value: endpoint,
            revision,
        })
    }

    async fn send(&self, method: Method, path: &str) -> Result<Response, ApiError> {
        self.client
            .request(method, format!("{}{}", self.base_url, path))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(ApiError::transport)
    }

    async fn decode<T: for<'de> Deserialize<'de>>(
        &self,
        response: Response,
    ) -> Result<T, ApiError> {
        let status = response.status();
        let request_id = response
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        if !status.is_success() {
            let body = response.json::<ErrorEnvelope>().await.ok();
            let error = body.map(|v| v.error).unwrap_or_default();
            return Err(ApiError {
                status: Some(status),
                code: error.code,
                message: error.message.unwrap_or_else(|| {
                    status
                        .canonical_reason()
                        .unwrap_or("request failed")
                        .to_owned()
                }),
                request_id,
                retry_after,
                kind: ErrorKind::Http,
            });
        }
        response.json().await.map_err(ApiError::decode)
    }
}

#[derive(Debug, Serialize)]
struct CreateEndpoint<'a> {
    subnet: &'a str,
    name: &'a str,
}
use serde::Serialize;

#[derive(Deserialize)]
struct NetworkPayload {
    revision: i64,
    config: NetworkConfig,
}

#[derive(Deserialize)]
struct NetworkListPayload {
    items: Vec<NetworkListItem>,
}

#[derive(Deserialize)]
struct NetworkListItem {
    revision: i64,
    config: NetworkConfig,
}

/// Reconciliation state returned by `GET /v1/networks/{name}/status`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStatus {
    pub network: String,
    pub desired_revision: i64,
    pub observed_revision: i64,
    pub applied_revision: Option<i64>,
    pub status: String,
    pub error: Option<String>,
}
#[derive(Deserialize, Default)]
struct ErrorEnvelope {
    #[serde(default)]
    error: ErrorBody,
}
#[derive(Deserialize, Default)]
struct ErrorBody {
    code: Option<String>,
    message: Option<String>,
}

fn parse_etag(value: &str) -> Option<i64> {
    value
        .trim_matches('"')
        .parse()
        .ok()
        .filter(|revision| *revision >= 0)
}

fn response_revision(response: &Response) -> Result<i64, ApiError> {
    response
        .headers()
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_etag)
        .ok_or_else(|| ApiError::protocol("response is missing a valid revision ETag"))
}

fn path_segment(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(char::from(byte));
        } else {
            use fmt::Write;
            let _ = write!(output, "%{byte:02X}");
        }
    }
    output
}

/// Error returned by the SDK, including stable server error details when available.
#[derive(Debug, Error)]
#[error("{message}")]
pub struct ApiError {
    message: String,
    status: Option<StatusCode>,
    code: Option<String>,
    request_id: Option<String>,
    retry_after: Option<u64>,
    kind: ErrorKind,
}

#[derive(Debug)]
enum ErrorKind {
    Client,
    Transport,
    Decode,
    Protocol,
    Http,
}

impl ApiError {
    fn invalid_client(error: impl fmt::Display) -> Self {
        Self::new(ErrorKind::Client, error.to_string())
    }
    fn transport(error: reqwest::Error) -> Self {
        Self::new(ErrorKind::Transport, error.to_string())
    }
    fn decode(error: reqwest::Error) -> Self {
        Self::new(ErrorKind::Decode, error.to_string())
    }
    fn protocol(message: &str) -> Self {
        Self::new(ErrorKind::Protocol, message.to_owned())
    }
    fn new(kind: ErrorKind, message: String) -> Self {
        Self {
            message,
            status: None,
            code: None,
            request_id: None,
            retry_after: None,
            kind,
        }
    }
    /// HTTP status for server responses.
    pub fn status(&self) -> StatusCode {
        self.status.unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
    /// Stable API error code, when provided by the server.
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }
    /// Request identifier useful when looking up server logs.
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }
    /// Suggested retry delay in seconds, when supplied by the server.
    pub fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }
    /// True when failure occurred before an HTTP response was received.
    pub fn is_transport(&self) -> bool {
        matches!(self.kind, ErrorKind::Transport)
    }
}
