//! Typed client for the vNET administrator HTTP API.

use ipnet::IpNet;
use reqwest::{Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use std::{fmt, net::SocketAddr, time::Duration};
use thiserror::Error;
use vnet_core::{ApplyResult, Endpoint, GatewaySpec, NetworkConfig, PolicySpec, SubnetSpec};

/// A value returned with the desired-state revision observed by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revisioned<T> {
    pub value: T,
    pub revision: i64,
    pub operation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationMetadata {
    pub operation_id: Option<String>,
    pub revision: Option<i64>,
    pub peer_revision: Option<i64>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuditSource {
    #[default]
    Http,
    Cli,
    Helper,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub enum LocalAuditOperation {
    #[serde(rename = "network.apply")]
    NetworkApply,
    #[serde(rename = "network.delete")]
    NetworkDelete,
    #[serde(rename = "endpoint.create")]
    EndpointCreate,
    #[serde(rename = "endpoint.delete")]
    EndpointDelete,
    #[serde(rename = "endpoint.cleanup")]
    EndpointCleanup,
    #[serde(rename = "network.reconcile")]
    NetworkReconcile,
    #[serde(rename = "overlay.reconcile")]
    OverlayReconcile,
    #[serde(rename = "overlay.automatic_reconcile")]
    OverlayAutomaticReconcile,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LocalAuditOutcome {
    Accepted,
    Rejected,
    Applied,
    Failed,
}

/// One persisted HTTP or local administrator operation.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: i64,
    pub occurred_at: i64,
    pub completed_at: Option<i64>,
    pub request_id: String,
    pub actor_fingerprint: Option<String>,
    pub method: Option<String>,
    pub target: String,
    pub response_status: Option<u16>,
    #[serde(default)]
    pub source: AuditSource,
    #[serde(default)]
    pub actor_uid: Option<u32>,
    #[serde(default)]
    pub operation: Option<LocalAuditOperation>,
    #[serde(default)]
    pub revision: Option<i64>,
    #[serde(default)]
    pub outcome: Option<LocalAuditOutcome>,
}

/// A page of newest-first audit events and the cursor for the preceding page.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditPage {
    pub items: Vec<AuditEvent>,
    pub next_cursor: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OperationPage {
    pub items: Vec<Operation>,
    pub next_cursor: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Operation {
    pub id: String,
    pub network: String,
    pub revision: i64,
    pub kind: String,
    pub status: String,
    pub created_at: String,
    pub completed_at: Option<String>,
    pub targets: Vec<OperationTarget>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OperationTarget {
    pub kind: String,
    pub network: String,
    pub revision: i64,
    pub node: Option<String>,
    pub authority_generation: Option<i64>,
    pub authority_revision: Option<i64>,
    pub observed_revision: Option<i64>,
    pub applied_revision: Option<i64>,
    pub status: String,
    pub error: Option<String>,
    pub updated_at: String,
}

#[derive(Deserialize)]
struct OperationPayload {
    operation: Operation,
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

    /// Check whether the controller's versioned HTTP API is responding.
    pub async fn health(&self) -> Result<HealthStatus, ApiError> {
        let response = self.send(Method::GET, "/healthz").await?;
        self.decode(response).await
    }

    /// Fetch authenticated controller and reconciliation metrics in Prometheus text format.
    pub async fn metrics(&self) -> Result<String, ApiError> {
        self.ensure_success(self.send(Method::GET, "/metrics").await?)
            .await?
            .text()
            .await
            .map_err(ApiError::decode)
    }

    /// Read the durable management audit trail, newest events first.
    pub async fn audit_events(
        &self,
        before_id: Option<i64>,
        limit: Option<u16>,
    ) -> Result<AuditPage, ApiError> {
        let limit = limit.unwrap_or(50);
        if !(1..=200).contains(&limit) || before_id.is_some_and(|id| id <= 0) {
            return Err(ApiError::invalid_client(
                "audit limit must be 1-200 and before_id must be positive",
            ));
        }
        let mut path = format!("/v1/audit?limit={limit}");
        if let Some(before_id) = before_id {
            path.push_str(&format!("&before_id={before_id}"));
        }
        let response = self.send(Method::GET, &path).await?;
        self.decode(response).await
    }

    /// List durable reconciliation operations, newest first.
    pub async fn operations(
        &self,
        network: Option<&str>,
        before_id: Option<i64>,
        limit: Option<u16>,
    ) -> Result<OperationPage, ApiError> {
        let limit = limit.unwrap_or(50);
        if !(1..=200).contains(&limit) || before_id.is_some_and(|id| id <= 0) {
            return Err(ApiError::invalid_client(
                "operation limit must be 1-200 and before_id must be positive",
            ));
        }
        let mut path = format!("/v1/operations?limit={limit}");
        if let Some(network) = network {
            path.push_str("&network=");
            path.push_str(&path_segment(network));
        }
        if let Some(before_id) = before_id {
            path.push_str(&format!("&before_id={before_id}"));
        }
        self.decode(self.send(Method::GET, &path).await?).await
    }

    /// Fetch one durable operation by its opaque public ID.
    pub async fn operation(&self, operation_id: &str) -> Result<Operation, ApiError> {
        let payload: OperationPayload = self
            .decode(
                self.send(
                    Method::GET,
                    &format!("/v1/operations/{}", path_segment(operation_id)),
                )
                .await?,
            )
            .await?;
        Ok(payload.operation)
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
            operation_id: None,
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
                operation_id: None,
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

    /// Read desired subnet inventory at the network's current revision.
    pub async fn network_subnets(&self, name: &str) -> Result<NetworkSubnetList, ApiError> {
        self.decode(
            self.send(
                Method::GET,
                &format!("/v1/networks/{}/subnets", path_segment(name)),
            )
            .await?,
        )
        .await
    }

    /// Read desired gateway configuration. `gateway` is `None` when no gateway is configured.
    pub async fn network_gateway(&self, name: &str) -> Result<NetworkGateway, ApiError> {
        self.decode(
            self.send(
                Method::GET,
                &format!("/v1/networks/{}/gateway", path_segment(name)),
            )
            .await?,
        )
        .await
    }

    /// Read configured network policies at the current desired revision.
    pub async fn network_policies(&self, name: &str) -> Result<NetworkPolicyList, ApiError> {
        self.decode(
            self.send(
                Method::GET,
                &format!("/v1/networks/{}/policies", path_segment(name)),
            )
            .await?,
        )
        .await
    }

    /// Read local subnet routes and active authorized overlay prefix intent.
    /// These are desired routes; the response does not claim kernel installation.
    pub async fn network_routes(&self, name: &str) -> Result<NetworkRouteList, ApiError> {
        self.decode(
            self.send(
                Method::GET,
                &format!("/v1/networks/{}/routes", path_segment(name)),
            )
            .await?,
        )
        .await
    }

    /// List direct peering approvals involving a network.
    pub async fn network_peerings(&self, name: &str) -> Result<NetworkPeeringList, ApiError> {
        self.decode(
            self.send(
                Method::GET,
                &format!("/v1/networks/{}/peers", path_segment(name)),
            )
            .await?,
        )
        .await
    }

    /// Approve direct peering from one network's side.
    pub async fn approve_network_peering(
        &self,
        network: &str,
        peer: &str,
    ) -> Result<NetworkPeering, ApiError> {
        self.approve_network_peering_inner(network, peer, None)
            .await
            .map(|(peering, _)| peering)
    }

    /// Approve direct peering with a caller-supplied idempotency key.
    pub async fn approve_network_peering_idempotent(
        &self,
        network: &str,
        peer: &str,
        idempotency_key: &str,
    ) -> Result<NetworkPeering, ApiError> {
        self.approve_network_peering_inner(network, peer, Some(idempotency_key))
            .await
            .map(|(peering, _)| peering)
    }

    pub async fn approve_network_peering_with_operation(
        &self,
        network: &str,
        peer: &str,
    ) -> Result<(NetworkPeering, MutationMetadata), ApiError> {
        self.approve_network_peering_inner(network, peer, None)
            .await
    }

    pub async fn approve_network_peering_idempotent_with_operation(
        &self,
        network: &str,
        peer: &str,
        idempotency_key: &str,
    ) -> Result<(NetworkPeering, MutationMetadata), ApiError> {
        self.approve_network_peering_inner(network, peer, Some(idempotency_key))
            .await
    }

    async fn approve_network_peering_inner(
        &self,
        network: &str,
        peer: &str,
        idempotency_key: Option<&str>,
    ) -> Result<(NetworkPeering, MutationMetadata), ApiError> {
        let response = self
            .client
            .request(
                Method::POST,
                format!(
                    "{}/v1/networks/{}/peers/{}",
                    self.base_url,
                    path_segment(network),
                    path_segment(peer)
                ),
            )
            .bearer_auth(&self.token);
        let response = if let Some(key) = idempotency_key {
            response.header("Idempotency-Key", key)
        } else {
            response
        }
        .send()
        .await
        .map_err(ApiError::transport)?;
        let response = self.ensure_success(response).await?;
        let metadata = response_mutation_metadata(&response);
        let result: NetworkPeeringMutation = self.decode(response).await?;
        Ok((result.peering, metadata))
    }

    /// Revoke direct peering approval from one network's side.
    pub async fn revoke_network_peering(&self, network: &str, peer: &str) -> Result<(), ApiError> {
        self.revoke_network_peering_inner(network, peer, None)
            .await
            .map(|_| ())
    }

    /// Revoke direct peering with a caller-supplied idempotency key.
    pub async fn revoke_network_peering_idempotent(
        &self,
        network: &str,
        peer: &str,
        idempotency_key: &str,
    ) -> Result<(), ApiError> {
        self.revoke_network_peering_inner(network, peer, Some(idempotency_key))
            .await
            .map(|_| ())
    }

    pub async fn revoke_network_peering_with_operation(
        &self,
        network: &str,
        peer: &str,
    ) -> Result<MutationMetadata, ApiError> {
        self.revoke_network_peering_inner(network, peer, None).await
    }

    pub async fn revoke_network_peering_idempotent_with_operation(
        &self,
        network: &str,
        peer: &str,
        idempotency_key: &str,
    ) -> Result<MutationMetadata, ApiError> {
        self.revoke_network_peering_inner(network, peer, Some(idempotency_key))
            .await
    }

    async fn revoke_network_peering_inner(
        &self,
        network: &str,
        peer: &str,
        idempotency_key: Option<&str>,
    ) -> Result<MutationMetadata, ApiError> {
        let mut request = self
            .client
            .request(
                Method::DELETE,
                format!(
                    "{}/v1/networks/{}/peers/{}",
                    self.base_url,
                    path_segment(network),
                    path_segment(peer)
                ),
            )
            .bearer_auth(&self.token);
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        let response = self.ensure_success(response).await?;
        Ok(response_mutation_metadata(&response))
    }

    /// Create or update a network definition. Supply its current revision when updating.
    pub async fn apply_network(
        &self,
        config: &NetworkConfig,
        expected_revision: Option<i64>,
    ) -> Result<Revisioned<ApplyResult>, ApiError> {
        self.apply_network_inner(config, expected_revision, None)
            .await
    }

    /// Create or update a network with a caller-supplied idempotency key.
    /// Reuse the same key and request after an ambiguous transport failure to
    /// retrieve the original successful response from the controller.
    pub async fn apply_network_idempotent(
        &self,
        config: &NetworkConfig,
        expected_revision: Option<i64>,
        idempotency_key: &str,
    ) -> Result<Revisioned<ApplyResult>, ApiError> {
        self.apply_network_inner(config, expected_revision, Some(idempotency_key))
            .await
    }

    async fn apply_network_inner(
        &self,
        config: &NetworkConfig,
        expected_revision: Option<i64>,
        idempotency_key: Option<&str>,
    ) -> Result<Revisioned<ApplyResult>, ApiError> {
        let mut request = self
            .client
            .request(Method::POST, format!("{}/v1/networks", self.base_url))
            .bearer_auth(&self.token)
            .json(config);
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        if let Some(revision) = expected_revision {
            request = request.header(header::IF_MATCH, revision);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        let response = self.ensure_success(response).await?;
        let revision = response_revision(&response)?;
        let operation_id = response_operation_id(&response);
        let result = self.decode(response).await?;
        Ok(Revisioned {
            value: result,
            revision,
            operation_id,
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
        self.create_endpoint_inner(network, subnet, name, expected_revision, None)
            .await
    }

    /// Allocate an endpoint with a caller-supplied idempotency key.
    /// Reuse the same key and request after an ambiguous transport failure to
    /// retrieve the original endpoint and revision from the controller.
    pub async fn create_endpoint_idempotent(
        &self,
        network: &str,
        subnet: &str,
        name: &str,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<Revisioned<Endpoint>, ApiError> {
        self.create_endpoint_inner(
            network,
            subnet,
            name,
            expected_revision,
            Some(idempotency_key),
        )
        .await
    }

    async fn create_endpoint_inner(
        &self,
        network: &str,
        subnet: &str,
        name: &str,
        expected_revision: i64,
        idempotency_key: Option<&str>,
    ) -> Result<Revisioned<Endpoint>, ApiError> {
        let mut request = self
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
            .json(&CreateEndpoint { subnet, name });
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        let response = self.ensure_success(response).await?;
        let revision = response_revision(&response)?;
        let operation_id = response_operation_id(&response);
        let endpoint = self.decode(response).await?;
        Ok(Revisioned {
            value: endpoint,
            revision,
            operation_id,
        })
    }

    /// List the endpoints currently allocated to a network.
    pub async fn list_endpoints(&self, network: &str) -> Result<EndpointList, ApiError> {
        let response = self
            .send(
                Method::GET,
                &format!("/v1/networks/{}/endpoints", path_segment(network)),
            )
            .await?;
        self.decode(response).await
    }

    /// List active nodes authorized on one network.
    pub async fn list_nodes(&self, network: &str) -> Result<NodeList, ApiError> {
        let response = self
            .send(
                Method::GET,
                &format!("/v1/networks/{}/nodes", path_segment(network)),
            )
            .await?;
        self.decode(response).await
    }

    /// Request endpoint deletion using optimistic concurrency via `If-Match`.
    pub async fn delete_endpoint(
        &self,
        network: &str,
        endpoint: &str,
        expected_revision: i64,
    ) -> Result<Revisioned<DeletedEndpoint>, ApiError> {
        self.delete_endpoint_inner(network, endpoint, expected_revision, None)
            .await
    }

    /// Delete an endpoint with a caller-supplied idempotency key.
    pub async fn delete_endpoint_idempotent(
        &self,
        network: &str,
        endpoint: &str,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<Revisioned<DeletedEndpoint>, ApiError> {
        self.delete_endpoint_inner(network, endpoint, expected_revision, Some(idempotency_key))
            .await
    }

    async fn delete_endpoint_inner(
        &self,
        network: &str,
        endpoint: &str,
        expected_revision: i64,
        idempotency_key: Option<&str>,
    ) -> Result<Revisioned<DeletedEndpoint>, ApiError> {
        let mut request = self
            .client
            .request(
                Method::DELETE,
                format!(
                    "{}/v1/networks/{}/endpoints/{}",
                    self.base_url,
                    path_segment(network),
                    path_segment(endpoint)
                ),
            )
            .bearer_auth(&self.token)
            .header(header::IF_MATCH, expected_revision);
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        let response = self.ensure_success(response).await?;
        let revision = response_revision(&response)?;
        let operation_id = response_operation_id(&response);
        let value = self.decode(response).await?;
        Ok(Revisioned {
            value,
            revision,
            operation_id,
        })
    }

    /// Request network deletion using optimistic concurrency via `If-Match`.
    pub async fn delete_network(
        &self,
        network: &str,
        expected_revision: i64,
    ) -> Result<DeletedNetwork, ApiError> {
        self.delete_network_inner(network, expected_revision, None)
            .await
    }

    /// Delete a network with a caller-supplied idempotency key.
    pub async fn delete_network_idempotent(
        &self,
        network: &str,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<DeletedNetwork, ApiError> {
        self.delete_network_inner(network, expected_revision, Some(idempotency_key))
            .await
    }

    async fn delete_network_inner(
        &self,
        network: &str,
        expected_revision: i64,
        idempotency_key: Option<&str>,
    ) -> Result<DeletedNetwork, ApiError> {
        let mut request = self
            .client
            .request(
                Method::DELETE,
                format!("{}/v1/networks/{}", self.base_url, path_segment(network)),
            )
            .bearer_auth(&self.token)
            .header(header::IF_MATCH, expected_revision);
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        let response = self.ensure_success(response).await?;
        let operation_id = response_operation_id(&response);
        let mut result: DeletedNetwork = self.decode(response).await?;
        result.operation_id = operation_id;
        Ok(result)
    }

    /// Issue a one-time enrollment token bound to a network, identity, and prefixes.
    pub async fn issue_enrollment(
        &self,
        network: &str,
        identity: &str,
        prefixes: &[IpNet],
        expires_in_seconds: u64,
    ) -> Result<EnrollmentToken, ApiError> {
        self.json_request(
            Method::POST,
            "/v1/identity/enrollments",
            &IssueEnrollment {
                network,
                identity,
                prefixes,
                expires_in_seconds,
            },
        )
        .await
    }

    /// Issue an enrollment token with a caller-supplied idempotency key.
    pub async fn issue_enrollment_idempotent(
        &self,
        network: &str,
        identity: &str,
        prefixes: &[IpNet],
        expires_in_seconds: u64,
        idempotency_key: &str,
    ) -> Result<EnrollmentToken, ApiError> {
        self.json_request_with_key(
            Method::POST,
            "/v1/identity/enrollments",
            &IssueEnrollment {
                network,
                identity,
                prefixes,
                expires_in_seconds,
            },
            Some(idempotency_key),
        )
        .await
    }

    /// Consume an enrollment token and enroll its bound identity.
    pub async fn enroll(
        &self,
        token: &str,
        tunnel_public_key: &str,
    ) -> Result<EnrolledNode, ApiError> {
        self.json_request(
            Method::POST,
            "/v1/identity/enroll",
            &EnrollNode {
                token,
                tunnel_public_key,
            },
        )
        .await
    }

    /// Consume an enrollment token with a caller-supplied idempotency key.
    pub async fn enroll_idempotent(
        &self,
        token: &str,
        tunnel_public_key: &str,
        idempotency_key: &str,
    ) -> Result<EnrolledNode, ApiError> {
        self.json_request_with_key(
            Method::POST,
            "/v1/identity/enroll",
            &EnrollNode {
                token,
                tunnel_public_key,
            },
            Some(idempotency_key),
        )
        .await
    }

    /// List active peers authorized on one network.
    pub async fn authorized_peers(&self, network: &str) -> Result<PeerList, ApiError> {
        let response = self
            .send(
                Method::GET,
                &format!("/v1/identity/networks/{}/peers", path_segment(network)),
            )
            .await?;
        self.decode(response).await
    }

    /// Rotate a membership tunnel key, optionally selecting its network.
    pub async fn rotate_key(
        &self,
        identity: &str,
        network: Option<&str>,
        expected_current_key: &str,
        new_key: &str,
    ) -> Result<(), ApiError> {
        self.empty_json_request(
            Method::PUT,
            &format!("/v1/identity/nodes/{}/key", path_segment(identity)),
            &RotateKey {
                network,
                expected_current_key,
                new_key,
            },
        )
        .await
    }

    /// Rotate a membership tunnel key with a caller-supplied idempotency key.
    pub async fn rotate_key_idempotent(
        &self,
        identity: &str,
        network: Option<&str>,
        expected_current_key: &str,
        new_key: &str,
        idempotency_key: &str,
    ) -> Result<(), ApiError> {
        self.empty_json_request_with_key(
            Method::PUT,
            &format!("/v1/identity/nodes/{}/key", path_segment(identity)),
            &RotateKey {
                network,
                expected_current_key,
                new_key,
            },
            Some(idempotency_key),
        )
        .await
    }

    /// Set a membership's advertised WireGuard socket endpoint.
    pub async fn set_identity_endpoint(
        &self,
        identity: &str,
        network: Option<&str>,
        endpoint: SocketAddr,
    ) -> Result<(), ApiError> {
        self.empty_json_request(
            Method::PUT,
            &format!("/v1/identity/nodes/{}/endpoint", path_segment(identity)),
            &SetIdentityEndpoint { network, endpoint },
        )
        .await
    }

    /// Set a membership's advertised endpoint with a caller-supplied key.
    pub async fn set_identity_endpoint_idempotent(
        &self,
        identity: &str,
        network: Option<&str>,
        endpoint: SocketAddr,
        idempotency_key: &str,
    ) -> Result<(), ApiError> {
        self.empty_json_request_with_key(
            Method::PUT,
            &format!("/v1/identity/nodes/{}/endpoint", path_segment(identity)),
            &SetIdentityEndpoint { network, endpoint },
            Some(idempotency_key),
        )
        .await
    }

    /// Revoke an identity and all its network memberships.
    pub async fn revoke_identity(&self, identity: &str) -> Result<(), ApiError> {
        self.empty_request(
            Method::DELETE,
            &format!("/v1/identity/nodes/{}", path_segment(identity)),
        )
        .await
    }

    /// Revoke an identity with a caller-supplied idempotency key.
    pub async fn revoke_identity_idempotent(
        &self,
        identity: &str,
        idempotency_key: &str,
    ) -> Result<(), ApiError> {
        self.empty_request_with_key(
            Method::DELETE,
            &format!("/v1/identity/nodes/{}", path_segment(identity)),
            Some(idempotency_key),
        )
        .await
    }

    /// Provision a remote agent certificate fingerprint for a membership.
    pub async fn provision_agent_credential(
        &self,
        network: &str,
        identity: &str,
        fingerprint: &str,
    ) -> Result<AgentCredential, ApiError> {
        self.json_request(
            Method::POST,
            "/v1/identity/agent-credentials",
            &ProvisionAgentCredential {
                network,
                identity,
                fingerprint,
            },
        )
        .await
    }

    /// Provision an agent fingerprint with a caller-supplied idempotency key.
    pub async fn provision_agent_credential_idempotent(
        &self,
        network: &str,
        identity: &str,
        fingerprint: &str,
        idempotency_key: &str,
    ) -> Result<AgentCredential, ApiError> {
        self.json_request_with_key(
            Method::POST,
            "/v1/identity/agent-credentials",
            &ProvisionAgentCredential {
                network,
                identity,
                fingerprint,
            },
            Some(idempotency_key),
        )
        .await
    }

    /// Replace a remote agent fingerprint using its expected current value.
    pub async fn replace_agent_credential(
        &self,
        network: &str,
        identity: &str,
        expected_fingerprint: &str,
        new_fingerprint: &str,
    ) -> Result<AgentCredential, ApiError> {
        self.json_request(
            Method::PUT,
            "/v1/identity/agent-credentials",
            &ReplaceAgentCredential {
                network,
                identity,
                expected_fingerprint,
                new_fingerprint,
            },
        )
        .await
    }

    /// Replace an agent fingerprint with a caller-supplied idempotency key.
    pub async fn replace_agent_credential_idempotent(
        &self,
        network: &str,
        identity: &str,
        expected_fingerprint: &str,
        new_fingerprint: &str,
        idempotency_key: &str,
    ) -> Result<AgentCredential, ApiError> {
        self.json_request_with_key(
            Method::PUT,
            "/v1/identity/agent-credentials",
            &ReplaceAgentCredential {
                network,
                identity,
                expected_fingerprint,
                new_fingerprint,
            },
            Some(idempotency_key),
        )
        .await
    }

    /// Revoke a remote agent certificate credential.
    pub async fn revoke_agent_credential(
        &self,
        network: &str,
        identity: &str,
    ) -> Result<(), ApiError> {
        self.empty_request(
            Method::DELETE,
            &format!(
                "/v1/identity/networks/{}/nodes/{}/agent-credential",
                path_segment(network),
                path_segment(identity)
            ),
        )
        .await
    }

    /// Revoke an agent credential with a caller-supplied idempotency key.
    pub async fn revoke_agent_credential_idempotent(
        &self,
        network: &str,
        identity: &str,
        idempotency_key: &str,
    ) -> Result<(), ApiError> {
        self.empty_request_with_key(
            Method::DELETE,
            &format!(
                "/v1/identity/networks/{}/nodes/{}/agent-credential",
                path_segment(network),
                path_segment(identity)
            ),
            Some(idempotency_key),
        )
        .await
    }

    /// Get endpoints assigned to a node's authority snapshot.
    pub async fn assigned_endpoints(
        &self,
        network: &str,
        identity: &str,
    ) -> Result<AssignedEndpoints, ApiError> {
        let response = self
            .send(
                Method::GET,
                &format!(
                    "/v1/identity/networks/{}/nodes/{}/endpoints",
                    path_segment(network),
                    path_segment(identity)
                ),
            )
            .await?;
        self.decode(response).await
    }

    /// Replace the endpoint IDs assigned to a node's authority snapshot.
    pub async fn set_assigned_endpoints(
        &self,
        network: &str,
        identity: &str,
        endpoint_ids: &[String],
    ) -> Result<AssignedEndpoints, ApiError> {
        self.json_request(
            Method::PUT,
            &format!(
                "/v1/identity/networks/{}/nodes/{}/endpoints",
                path_segment(network),
                path_segment(identity)
            ),
            &SetAgentEndpoints { endpoint_ids },
        )
        .await
    }

    /// Replace node endpoint assignments with a caller-supplied idempotency key.
    pub async fn set_assigned_endpoints_idempotent(
        &self,
        network: &str,
        identity: &str,
        endpoint_ids: &[String],
        idempotency_key: &str,
    ) -> Result<AssignedEndpoints, ApiError> {
        self.json_request_with_key(
            Method::PUT,
            &format!(
                "/v1/identity/networks/{}/nodes/{}/endpoints",
                path_segment(network),
                path_segment(identity)
            ),
            &SetAgentEndpoints { endpoint_ids },
            Some(idempotency_key),
        )
        .await
    }

    /// Read the current publication and agent report status for a node.
    pub async fn node_status(&self, network: &str, identity: &str) -> Result<NodeStatus, ApiError> {
        let response = self
            .send(
                Method::GET,
                &format!(
                    "/v1/identity/networks/{}/nodes/{}/status",
                    path_segment(network),
                    path_segment(identity)
                ),
            )
            .await?;
        self.decode(response).await
    }

    async fn json_request<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ApiError> {
        self.json_request_with_key(method, path, body, None).await
    }

    async fn json_request_with_key<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
        idempotency_key: Option<&str>,
    ) -> Result<T, ApiError> {
        let mut request = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .bearer_auth(&self.token)
            .json(body);
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        self.decode(response).await
    }

    async fn empty_json_request(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
    ) -> Result<(), ApiError> {
        self.empty_json_request_with_key(method, path, body, None)
            .await
    }

    async fn empty_json_request_with_key(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
        idempotency_key: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut request = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .bearer_auth(&self.token)
            .json(body);
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        self.empty_response(response).await
    }

    async fn empty_request(&self, method: Method, path: &str) -> Result<(), ApiError> {
        self.empty_request_with_key(method, path, None).await
    }

    async fn empty_request_with_key(
        &self,
        method: Method,
        path: &str,
        idempotency_key: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut request = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .bearer_auth(&self.token);
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.send().await.map_err(ApiError::transport)?;
        self.empty_response(response).await
    }

    async fn empty_response(&self, response: Response) -> Result<(), ApiError> {
        if response.status().is_success() {
            return Ok(());
        }
        let _: serde_json::Value = self.decode(response).await?;
        Ok(())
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
        self.ensure_success(response)
            .await?
            .json()
            .await
            .map_err(ApiError::decode)
    }

    async fn ensure_success(&self, response: Response) -> Result<Response, ApiError> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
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
        let body = response.json::<ErrorEnvelope>().await.ok();
        let error = body.map(|v| v.error).unwrap_or_default();
        Err(ApiError {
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
        })
    }
}

/// Liveness response returned by the unauthenticated `GET /healthz` route.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct HealthStatus {
    pub status: String,
    pub api: String,
}

/// Endpoints returned by `GET /v1/networks/{name}/endpoints`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct EndpointList {
    pub items: Vec<Endpoint>,
}

/// Desired policy collection returned by `GET /v1/networks/{name}/policies`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPolicyList {
    pub api_version: String,
    pub network: String,
    pub revision: i64,
    pub state: String,
    pub items: Vec<PolicySpec>,
}

/// Desired subnet collection returned by `GET /v1/networks/{name}/subnets`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSubnetList {
    pub api_version: String,
    pub network: String,
    pub revision: i64,
    pub state: String,
    pub items: Vec<SubnetSpec>,
}

/// Desired gateway returned by `GET /v1/networks/{name}/gateway`.
/// A missing gateway is represented explicitly as `None` with state `absent`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkGateway {
    pub api_version: String,
    pub network: String,
    pub revision: i64,
    pub state: String,
    pub gateway: Option<GatewaySpec>,
}

/// One desired route intent row returned by `GET /v1/networks/{name}/routes`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RouteIntent {
    pub kind: String,
    pub destination: IpNet,
    pub subnet: Option<String>,
    pub peer: Option<String>,
    pub underlay_endpoint: Option<SocketAddr>,
}

/// Desired local and authorized overlay route collection.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRouteList {
    pub api_version: String,
    pub network: String,
    pub revision: i64,
    pub state: String,
    pub items: Vec<RouteIntent>,
}

/// One direct peering relationship and each network's explicit approval.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPeering {
    pub network: String,
    pub peer: String,
    pub approved_by_network: bool,
    pub approved_by_peer: bool,
    pub active: bool,
}

/// Direct peering relationships involving a network.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPeeringList {
    pub api_version: String,
    pub network: String,
    pub items: Vec<NetworkPeering>,
}

#[derive(Deserialize)]
struct NetworkPeeringMutation {
    peering: NetworkPeering,
}

/// Result returned after requesting endpoint deletion.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DeletedEndpoint {
    pub status: String,
    pub endpoint: Endpoint,
}

/// Result returned after requesting network deletion.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DeletedNetwork {
    pub network: String,
    pub status: String,
    #[serde(skip)]
    pub operation_id: Option<String>,
}

/// One-time enrollment secret and its network binding.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentToken {
    pub token: String,
    pub network: String,
    pub expires_at: i64,
}

impl fmt::Debug for EnrollmentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentToken")
            .field("token", &"[redacted]")
            .field("network", &self.network)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Membership created by consuming an enrollment token.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EnrolledNode {
    pub identity: String,
    pub network: String,
    pub tunnel_public_key: String,
    pub authorized_prefixes: Vec<IpNet>,
}

/// An active peer authorized on a network.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedPeer {
    pub identity: String,
    pub tunnel_public_key: String,
    pub endpoint: Option<SocketAddr>,
    pub allowed_prefixes: Vec<IpNet>,
}

/// Peer collection returned for one network.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PeerList {
    pub network: String,
    pub items: Vec<AuthorizedPeer>,
}

/// Node collection returned for one network.
pub type NodeList = PeerList;

/// Agent certificate fingerprint bound to an identity membership.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AgentCredential {
    pub network: String,
    pub identity: String,
    pub fingerprint: String,
}

/// Assigned endpoints included in a node's authority snapshot.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AssignedEndpoints {
    pub network: String,
    pub identity: String,
    pub items: Vec<Endpoint>,
}

/// Last agent report included in a node status response.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LastAgentReport {
    pub status: String,
    pub observed_revision: i64,
    pub applied_revision: Option<i64>,
    pub received_at: i64,
    pub contact_age_seconds: i64,
    pub grant_expires_at: i64,
}

/// Publication and last-report status for a network membership.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeStatus {
    pub identity: String,
    pub network: String,
    pub desired_revision: Option<i64>,
    pub publication_pending: bool,
    pub freshness: String,
    pub last_report: Option<LastAgentReport>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssueEnrollment<'a> {
    network: &'a str,
    identity: &'a str,
    prefixes: &'a [IpNet],
    expires_in_seconds: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrollNode<'a> {
    token: &'a str,
    tunnel_public_key: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RotateKey<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<&'a str>,
    expected_current_key: &'a str,
    new_key: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetIdentityEndpoint<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<&'a str>,
    endpoint: SocketAddr,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProvisionAgentCredential<'a> {
    network: &'a str,
    identity: &'a str,
    fingerprint: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReplaceAgentCredential<'a> {
    network: &'a str,
    identity: &'a str,
    expected_fingerprint: &'a str,
    new_fingerprint: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetAgentEndpoints<'a> {
    endpoint_ids: &'a [String],
}

#[derive(Debug, Serialize)]
struct CreateEndpoint<'a> {
    subnet: &'a str,
    name: &'a str,
}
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

fn response_operation_id(response: &Response) -> Option<String> {
    response
        .headers()
        .get("x-vnet-operation-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn response_mutation_metadata(response: &Response) -> MutationMetadata {
    MutationMetadata {
        operation_id: response_operation_id(response),
        revision: response_revision(response).ok(),
        peer_revision: response
            .headers()
            .get("x-vnet-peer-etag")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().strip_prefix('"')?.strip_suffix('"'))
            .and_then(|value| value.parse::<i64>().ok()),
    }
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
