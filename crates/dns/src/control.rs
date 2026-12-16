//! Validated wire messages for replacing the private DNS registry of one network.

use crate::{DnsError, EndpointRecord, ForwardingPolicy, ForwardingRule, Fqdn, Registry};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};
use thiserror::Error;

pub const DNS_CONTROL_VERSION: u16 = 1;
pub const LEGACY_REGISTRY_SNAPSHOT_VERSION: u16 = 1;
pub const REGISTRY_SNAPSHOT_VERSION: u16 = 2;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DnsControlError {
    #[error("unsupported DNS control version {0}")]
    ControlVersion(u16),
    #[error("unsupported DNS registry snapshot version {0}")]
    SnapshotVersion(u16),
    #[error("DNS control network ID is blank")]
    EmptyNetwork,
    #[error("DNS control message does not match the expected network")]
    NetworkMismatch,
    #[error("DNS snapshot endpoint ID is blank")]
    EmptyEndpoint,
    #[error("IP address {0} occurs more than once in a DNS snapshot endpoint")]
    DuplicateEndpointAddress(IpAddr),
    #[error("DNS snapshots require explicit upstreams for forwarding zones")]
    ForwardingEnabled,
    #[error("DNS control response does not match the request ID")]
    RequestMismatch,
    #[error("DNS control response does not match the requested operation")]
    UnexpectedResult,
    #[error(transparent)]
    Registry(#[from] DnsError),
}

/// Unvalidated DNS snapshot for one network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrySnapshot {
    pub version: u16,
    pub network: String,
    pub zone: String,
    #[serde(default)]
    pub forwarding: Vec<DnsForwardingSnapshot>,
    pub endpoints: Vec<DnsEndpointSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsForwardingSnapshot {
    pub zone: String,
    pub upstreams: Vec<SocketAddr>,
    #[serde(default)]
    pub validate_dnssec: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsEndpointSnapshot {
    pub endpoint_id: String,
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsControlRequest {
    pub version: u16,
    pub request_id: u64,
    pub network: String,
    pub operation: DnsControlOperation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "snapshot",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum DnsControlOperation {
    Replace(RegistrySnapshot),
    Probe,
    Stop,
}

#[derive(Debug)]
pub enum ValidatedDnsControlOperation {
    Replace(Registry),
    Probe,
    Stop,
}

impl DnsControlRequest {
    /// Validate the envelope and build the candidate registry before applying it.
    pub fn validate_for(
        &self,
        network: &str,
    ) -> Result<ValidatedDnsControlOperation, DnsControlError> {
        validate_control_version(self.version)?;
        validate_network(&self.network, network)?;
        match &self.operation {
            DnsControlOperation::Replace(snapshot) => {
                validate_network(&snapshot.network, network)?;
                Ok(ValidatedDnsControlOperation::Replace(
                    Registry::from_snapshot(snapshot)?,
                ))
            }
            DnsControlOperation::Probe => Ok(ValidatedDnsControlOperation::Probe),
            DnsControlOperation::Stop => Ok(ValidatedDnsControlOperation::Stop),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsControlResponse {
    pub version: u16,
    pub request_id: u64,
    pub network: String,
    pub result: DnsControlResult,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DnsControlResult {
    Applied,
    Ready,
    Stopped,
    Rejected { message: String },
}

impl DnsControlResponse {
    /// Match a response to its request. A valid rejection still conveys failure.
    pub fn validate_for(&self, request: &DnsControlRequest) -> Result<(), DnsControlError> {
        validate_control_version(self.version)?;
        validate_control_version(request.version)?;
        validate_network(&self.network, &request.network)?;
        if self.request_id != request.request_id {
            return Err(DnsControlError::RequestMismatch);
        }
        match (&request.operation, &self.result) {
            (DnsControlOperation::Replace(_), DnsControlResult::Applied)
            | (DnsControlOperation::Probe, DnsControlResult::Ready)
            | (DnsControlOperation::Stop, DnsControlResult::Stopped)
            | (_, DnsControlResult::Rejected { .. }) => Ok(()),
            _ => Err(DnsControlError::UnexpectedResult),
        }
    }
}

fn validate_control_version(version: u16) -> Result<(), DnsControlError> {
    if version != DNS_CONTROL_VERSION {
        return Err(DnsControlError::ControlVersion(version));
    }
    Ok(())
}

fn validate_network(network: &str, expected: &str) -> Result<(), DnsControlError> {
    require_network(network)?;
    if network != expected {
        return Err(DnsControlError::NetworkMismatch);
    }
    Ok(())
}

fn require_network(network: &str) -> Result<(), DnsControlError> {
    if network.trim().is_empty() {
        return Err(DnsControlError::EmptyNetwork);
    }
    Ok(())
}

impl Registry {
    /// Rebuild one private DNS scope through the registry's validation APIs.
    pub fn from_snapshot(snapshot: &RegistrySnapshot) -> Result<Self, DnsControlError> {
        if !matches!(
            snapshot.version,
            LEGACY_REGISTRY_SNAPSHOT_VERSION | REGISTRY_SNAPSHOT_VERSION
        ) {
            return Err(DnsControlError::SnapshotVersion(snapshot.version));
        }
        require_network(&snapshot.network)?;
        let zone = Fqdn::parse(&snapshot.zone)?;
        let forwarding = if snapshot.version == LEGACY_REGISTRY_SNAPSHOT_VERSION {
            if !snapshot.forwarding.is_empty() {
                return Err(DnsControlError::SnapshotVersion(snapshot.version));
            }
            ForwardingPolicy::Disabled
        } else {
            ForwardingPolicy::Rules(
                snapshot
                    .forwarding
                    .iter()
                    .map(|rule| {
                        Ok(ForwardingRule {
                            zone: Fqdn::parse(format!(
                                "{}.",
                                rule.zone.strip_suffix('.').unwrap_or(&rule.zone)
                            ))?,
                            upstreams: rule.upstreams.clone(),
                            validate_dnssec: rule.validate_dnssec,
                        })
                    })
                    .collect::<Result<Vec<_>, DnsError>>()?,
            )
        };
        let mut registry = Registry::new();
        registry.add_network(&snapshot.network, zone, forwarding)?;
        for endpoint in &snapshot.endpoints {
            if endpoint.endpoint_id.trim().is_empty() {
                return Err(DnsControlError::EmptyEndpoint);
            }
            let name = Fqdn::parse(&endpoint.name)?;
            let mut addresses = BTreeSet::new();
            for address in &endpoint.addresses {
                if !addresses.insert(*address) {
                    return Err(DnsControlError::DuplicateEndpointAddress(*address));
                }
            }
            let record = EndpointRecord::new(&endpoint.endpoint_id, name, addresses)?;
            registry.add_endpoint(&snapshot.network, record)?;
        }
        Ok(registry)
    }
    /// Export the selected private DNS scope as an independent snapshot.
    pub fn snapshot_for(&self, network: &str) -> Result<RegistrySnapshot, DnsControlError> {
        require_network(network)?;
        let state = self.network(network)?;
        let forwarding = match &state.forwarding {
            ForwardingPolicy::Disabled => Vec::new(),
            ForwardingPolicy::Rules(rules) => rules
                .iter()
                .map(|rule| DnsForwardingSnapshot {
                    zone: rule.zone.as_str().into(),
                    upstreams: rule.upstreams.clone(),
                    validate_dnssec: rule.validate_dnssec,
                })
                .collect(),
            ForwardingPolicy::AllowZones(_) => return Err(DnsControlError::ForwardingEnabled),
        };
        let mut endpoints = Vec::with_capacity(state.endpoints.len());
        for endpoint in state.endpoints.values() {
            if endpoint.endpoint_id.trim().is_empty() {
                return Err(DnsControlError::EmptyEndpoint);
            }
            endpoints.push(DnsEndpointSnapshot {
                endpoint_id: endpoint.endpoint_id.clone(),
                name: endpoint.name.as_str().into(),
                addresses: endpoint.addresses.iter().copied().collect(),
            });
        }
        Ok(RegistrySnapshot {
            version: REGISTRY_SNAPSHOT_VERSION,
            network: network.into(),
            zone: state.zone.as_str().into(),
            forwarding,
            endpoints,
        })
    }
}
