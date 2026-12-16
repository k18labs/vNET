//! Network-scoped private DNS registry, control messages, and authoritative server.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use thiserror::Error;

mod control;
pub use control::{
    DNS_CONTROL_VERSION, DnsControlError, DnsControlOperation, DnsControlRequest,
    DnsControlResponse, DnsControlResult, DnsEndpointSnapshot, DnsForwardingSnapshot,
    REGISTRY_SNAPSHOT_VERSION, RegistrySnapshot, ValidatedDnsControlOperation,
};
mod server;
pub use server::{AuthoritativeServer, ServerError};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DnsError {
    #[error("invalid absolute DNS name: {0}")]
    InvalidName(String),
    #[error("DNS name {name} is outside private zone {zone}")]
    OutsideZone { name: String, zone: String },
    #[error("network already exists: {0}")]
    DuplicateNetwork(String),
    #[error("unknown network: {0}")]
    UnknownNetwork(String),
    #[error("endpoint {endpoint} already exists in network {network}")]
    DuplicateEndpoint { network: String, endpoint: String },
    #[error("unknown endpoint {endpoint} in network {network}")]
    UnknownEndpoint { network: String, endpoint: String },
    #[error("endpoint must have an address: {0}")]
    EmptyAddresses(String),
    #[error("address {address} belongs to {owner} in network {network}")]
    AddressConflict {
        network: String,
        address: IpAddr,
        owner: String,
    },
    #[error("invalid DNS forwarding rule: {0}")]
    InvalidForwardingRule(String),
    #[error("duplicate DNS forwarding zone: {0}")]
    DuplicateForwardingZone(String),
}

/// A validated lowercase absolute DNS name, including the final dot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fqdn(String);

impl Fqdn {
    pub fn parse(value: impl Into<String>) -> Result<Self, DnsError> {
        let value = value.into();
        if !valid_fqdn(&value) {
            return Err(DnsError::InvalidName(value));
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn is_within(&self, zone: &Self) -> bool {
        self == zone || self.0.ends_with(&format!(".{}", zone.0))
    }
}

fn valid_fqdn(value: &str) -> bool {
    if !value.ends_with('.') || value.len() > 254 || value == "." {
        return false;
    }
    value[..value.len() - 1].split('.').all(|label| {
        let b = label.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    })
}

/// One suffix-scoped forwarding rule and its ordered literal upstream endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingRule {
    pub zone: Fqdn,
    pub upstreams: Vec<SocketAddr>,
    pub validate_dnssec: bool,
}

/// Selected upstreams and validation policy for a forwarded query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingSettings {
    pub upstreams: Vec<SocketAddr>,
    pub validate_dnssec: bool,
}

pub const MAX_FORWARDING_RULES: usize = 32;
pub const MAX_FORWARDING_UPSTREAMS: usize = 4;

/// DNS forwarding is disabled unless explicit suffix rules are configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardingPolicy {
    Disabled,
    Rules(Vec<ForwardingRule>),
    /// Zone-only policy retained for registry policy checks; it cannot be snapshotted or forwarded.
    AllowZones(BTreeSet<Fqdn>),
}

impl ForwardingPolicy {
    fn allows(&self, name: &Fqdn) -> bool {
        match self {
            Self::Disabled => false,
            Self::Rules(rules) => rules.iter().any(|rule| name.is_within(&rule.zone)),
            Self::AllowZones(zones) => zones.iter().any(|z| name.is_within(z)),
        }
    }

    fn validate(&self) -> Result<(), DnsError> {
        let Self::Rules(rules) = self else {
            return Ok(());
        };
        if rules.len() > MAX_FORWARDING_RULES {
            return Err(DnsError::InvalidForwardingRule(format!(
                "at most {MAX_FORWARDING_RULES} zones are allowed"
            )));
        }
        let mut zones = BTreeSet::new();
        for rule in rules {
            if !zones.insert(&rule.zone) {
                return Err(DnsError::DuplicateForwardingZone(rule.zone.as_str().into()));
            }
            if rule.upstreams.is_empty() || rule.upstreams.len() > MAX_FORWARDING_UPSTREAMS {
                return Err(DnsError::InvalidForwardingRule(format!(
                    "zone {} must have between 1 and {MAX_FORWARDING_UPSTREAMS} upstreams",
                    rule.zone.as_str()
                )));
            }
            for upstream in &rule.upstreams {
                let ip = upstream.ip();
                if upstream.port() == 0
                    || ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || matches!(ip, IpAddr::V4(address) if address.is_broadcast())
                    || matches!(ip, IpAddr::V6(address) if address.to_ipv4_mapped().is_some())
                {
                    return Err(DnsError::InvalidForwardingRule(format!(
                        "upstream {upstream} must have a nonzero port and a unicast non-loopback address"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointRecord {
    pub endpoint_id: String,
    pub name: Fqdn,
    pub addresses: BTreeSet<IpAddr>,
}

impl EndpointRecord {
    pub fn new(
        id: impl Into<String>,
        name: Fqdn,
        addresses: impl IntoIterator<Item = IpAddr>,
    ) -> Result<Self, DnsError> {
        let endpoint_id = id.into();
        let addresses = addresses.into_iter().collect::<BTreeSet<_>>();
        if addresses.is_empty() {
            return Err(DnsError::EmptyAddresses(endpoint_id));
        }
        Ok(Self {
            endpoint_id,
            name,
            addresses,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answers {
    pub a: Vec<Ipv4Addr>,
    pub aaaa: Vec<Ipv6Addr>,
}
impl Answers {
    pub fn is_empty(&self) -> bool {
        self.a.is_empty() && self.aaaa.is_empty()
    }
}

#[derive(Debug)]
struct NetworkState {
    zone: Fqdn,
    forwarding: ForwardingPolicy,
    endpoints: BTreeMap<String, EndpointRecord>,
    owners: BTreeMap<IpAddr, String>,
}

#[derive(Debug, Default)]
pub struct Registry {
    networks: BTreeMap<String, NetworkState>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_network(
        &mut self,
        network: impl Into<String>,
        zone: Fqdn,
        forwarding: ForwardingPolicy,
    ) -> Result<(), DnsError> {
        let network = network.into();
        forwarding.validate()?;
        if self.networks.contains_key(&network) {
            return Err(DnsError::DuplicateNetwork(network));
        }
        self.networks.insert(
            network,
            NetworkState {
                zone,
                forwarding,
                endpoints: BTreeMap::new(),
                owners: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub fn remove_network(&mut self, network: &str) -> Result<(), DnsError> {
        self.networks
            .remove(network)
            .map(|_| ())
            .ok_or_else(|| DnsError::UnknownNetwork(network.into()))
    }

    pub fn add_endpoint(&mut self, network: &str, record: EndpointRecord) -> Result<(), DnsError> {
        let state = self.network_mut(network)?;
        if state.endpoints.contains_key(&record.endpoint_id) {
            return Err(DnsError::DuplicateEndpoint {
                network: network.into(),
                endpoint: record.endpoint_id,
            });
        }
        validate_record(network, state, &record, None)?;
        insert_record(state, record);
        Ok(())
    }

    /// Validation completes before any old records are removed.
    pub fn update_endpoint(
        &mut self,
        network: &str,
        record: EndpointRecord,
    ) -> Result<(), DnsError> {
        let state = self.network_mut(network)?;
        if !state.endpoints.contains_key(&record.endpoint_id) {
            return Err(DnsError::UnknownEndpoint {
                network: network.into(),
                endpoint: record.endpoint_id,
            });
        }
        validate_record(network, state, &record, Some(&record.endpoint_id))?;
        let old = state
            .endpoints
            .remove(&record.endpoint_id)
            .expect("checked");
        for address in old.addresses {
            state.owners.remove(&address);
        }
        insert_record(state, record);
        Ok(())
    }

    pub fn remove_endpoint(&mut self, network: &str, endpoint: &str) -> Result<(), DnsError> {
        let state = self.network_mut(network)?;
        let old = state
            .endpoints
            .remove(endpoint)
            .ok_or_else(|| DnsError::UnknownEndpoint {
                network: network.into(),
                endpoint: endpoint.into(),
            })?;
        for address in old.addresses {
            state.owners.remove(&address);
        }
        Ok(())
    }

    /// Only the selected network is examined. Out-of-zone names have no private answer.
    pub fn resolve(&self, network: &str, name: &Fqdn) -> Result<Answers, DnsError> {
        let state = self.network(network)?;
        if !name.is_within(&state.zone) {
            return Ok(Answers {
                a: vec![],
                aaaa: vec![],
            });
        }
        let mut a = BTreeSet::new();
        let mut aaaa = BTreeSet::new();
        for record in state.endpoints.values().filter(|r| &r.name == name) {
            for address in &record.addresses {
                match address {
                    IpAddr::V4(ip) => {
                        a.insert(*ip);
                    }
                    IpAddr::V6(ip) => {
                        aaaa.insert(*ip);
                    }
                }
            }
        }
        Ok(Answers {
            a: a.into_iter().collect(),
            aaaa: aaaa.into_iter().collect(),
        })
    }

    pub fn should_forward(&self, network: &str, name: &Fqdn) -> Result<bool, DnsError> {
        let state = self.network(network)?;
        Ok(!name.is_within(&state.zone) && state.forwarding.allows(name))
    }

    /// Return ordered upstreams for the most-specific matching out-of-zone suffix.
    pub fn forwarding_upstreams(
        &self,
        network: &str,
        name: &Fqdn,
    ) -> Result<Option<Vec<SocketAddr>>, DnsError> {
        let state = self.network(network)?;
        if name.is_within(&state.zone) {
            return Ok(None);
        }
        let ForwardingPolicy::Rules(rules) = &state.forwarding else {
            return Ok(None);
        };
        Ok(rules
            .iter()
            .filter(|rule| name.is_within(&rule.zone))
            .max_by_key(|rule| rule.zone.as_str().len())
            .map(|rule| rule.upstreams.clone()))
    }

    /// Return forwarding settings for the most-specific matching out-of-zone suffix.
    pub fn forwarding_settings(
        &self,
        network: &str,
        name: &Fqdn,
    ) -> Result<Option<ForwardingSettings>, DnsError> {
        let state = self.network(network)?;
        if name.is_within(&state.zone) {
            return Ok(None);
        }
        let ForwardingPolicy::Rules(rules) = &state.forwarding else {
            return Ok(None);
        };
        Ok(rules
            .iter()
            .filter(|rule| name.is_within(&rule.zone))
            .max_by_key(|rule| rule.zone.as_str().len())
            .map(|rule| ForwardingSettings {
                upstreams: rule.upstreams.clone(),
                validate_dnssec: rule.validate_dnssec,
            }))
    }

    /// Reports whether this registry is authoritative for the name in the selected network.
    pub fn is_authoritative(&self, network: &str, name: &Fqdn) -> Result<bool, DnsError> {
        Ok(name.is_within(&self.network(network)?.zone))
    }

    fn network(&self, id: &str) -> Result<&NetworkState, DnsError> {
        self.networks
            .get(id)
            .ok_or_else(|| DnsError::UnknownNetwork(id.into()))
    }
    fn network_mut(&mut self, id: &str) -> Result<&mut NetworkState, DnsError> {
        self.networks
            .get_mut(id)
            .ok_or_else(|| DnsError::UnknownNetwork(id.into()))
    }
}

fn validate_record(
    network: &str,
    state: &NetworkState,
    record: &EndpointRecord,
    replacing: Option<&str>,
) -> Result<(), DnsError> {
    if !record.name.is_within(&state.zone) {
        return Err(DnsError::OutsideZone {
            name: record.name.0.clone(),
            zone: state.zone.0.clone(),
        });
    }
    for address in &record.addresses {
        if let Some(owner) = state.owners.get(address)
            && Some(owner.as_str()) != replacing
        {
            return Err(DnsError::AddressConflict {
                network: network.into(),
                address: *address,
                owner: owner.clone(),
            });
        }
    }
    Ok(())
}

fn insert_record(state: &mut NetworkState, record: EndpointRecord) {
    for address in &record.addresses {
        state.owners.insert(*address, record.endpoint_id.clone());
    }
    state.endpoints.insert(record.endpoint_id.clone(), record);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    fn n(v: &str) -> Fqdn {
        Fqdn::parse(v).unwrap()
    }
    fn ep(id: &str, name: &str, ips: &[&str]) -> EndpointRecord {
        EndpointRecord::new(
            id,
            n(name),
            ips.iter().map(|v| IpAddr::from_str(v).unwrap()),
        )
        .unwrap()
    }

    fn snapshot_fixture() -> RegistrySnapshot {
        RegistrySnapshot {
            version: REGISTRY_SNAPSHOT_VERSION,
            network: "red".into(),
            zone: "svc.internal.".into(),
            forwarding: Vec::new(),
            endpoints: vec![DnsEndpointSnapshot {
                endpoint_id: "one".into(),
                name: "api.svc.internal.".into(),
                addresses: vec!["10.0.0.7".parse().unwrap(), "fd00::7".parse().unwrap()],
            }],
        }
    }

    #[test]
    fn snapshot_round_trip_preserves_single_network_and_dual_stack_answers() {
        let snapshot = snapshot_fixture();
        let mut red = Registry::from_snapshot(&snapshot).unwrap();
        red.add_network("blue", n("other.internal."), ForwardingPolicy::Disabled)
            .unwrap();
        let snapshot_bytes = serde_json::to_vec(&red.snapshot_for("red").unwrap()).unwrap();
        let parsed: RegistrySnapshot = serde_json::from_slice(&snapshot_bytes).unwrap();
        assert_eq!(parsed, snapshot);
        let rebuilt = Registry::from_snapshot(&parsed).unwrap();
        let name = n("api.svc.internal.");
        let answers = rebuilt.resolve("red", &name).unwrap();
        assert_eq!(answers.a, ["10.0.0.7".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(answers.aaaa, ["fd00::7".parse::<Ipv6Addr>().unwrap()]);
        assert!(rebuilt.resolve("blue", &name).is_err());
    }

    #[test]
    fn snapshot_rebuild_checks_data_and_reuses_registry_constraints() {
        let snapshot = snapshot_fixture();
        let mut invalid = snapshot.clone();
        invalid.version += 1;
        assert!(matches!(
            Registry::from_snapshot(&invalid),
            Err(DnsControlError::SnapshotVersion(_))
        ));
        let mut invalid = snapshot.clone();
        invalid.network.clear();
        assert!(matches!(
            Registry::from_snapshot(&invalid),
            Err(DnsControlError::EmptyNetwork)
        ));
        let mut invalid = snapshot.clone();
        invalid.zone = "invalid".into();
        assert!(Registry::from_snapshot(&invalid).is_err());

        for name in ["api.SVC.internal.", "api.other.internal."] {
            let mut invalid = snapshot.clone();
            invalid.endpoints[0].name = name.into();
            assert!(Registry::from_snapshot(&invalid).is_err());
        }
        for field in ["id", "address"] {
            let mut invalid = snapshot.clone();
            let mut second = DnsEndpointSnapshot {
                endpoint_id: "two".into(),
                name: "web.svc.internal.".into(),
                addresses: vec!["10.0.0.8".parse().unwrap()],
            };
            if field == "id" {
                second.endpoint_id = invalid.endpoints[0].endpoint_id.clone();
            } else {
                second.addresses = invalid.endpoints[0].addresses.clone();
            }
            invalid.endpoints.push(second);
            assert!(Registry::from_snapshot(&invalid).is_err(), "{field}");
        }
        let mut invalid = snapshot;
        let repeated = invalid.endpoints[0].addresses[0];
        invalid.endpoints[0].addresses.push(repeated);
        assert!(matches!(
            Registry::from_snapshot(&invalid),
            Err(DnsControlError::DuplicateEndpointAddress(_))
        ));
        invalid.endpoints[0].addresses.clear();
        assert!(matches!(
            Registry::from_snapshot(&invalid),
            Err(DnsControlError::Registry(DnsError::EmptyAddresses(_)))
        ));
        invalid.endpoints[0].endpoint_id.clear();
        assert!(matches!(
            Registry::from_snapshot(&invalid),
            Err(DnsControlError::EmptyEndpoint)
        ));
    }

    #[test]
    fn control_messages_validate_version_scope_and_acknowledgment() {
        let snapshot = snapshot_fixture();
        let request = DnsControlRequest {
            version: DNS_CONTROL_VERSION,
            request_id: 77,
            network: "red".into(),
            operation: DnsControlOperation::Replace(snapshot.clone()),
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        let decoded: DnsControlRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, request);
        assert!(matches!(
            decoded.validate_for("red").unwrap(),
            ValidatedDnsControlOperation::Replace(_)
        ));
        assert!(decoded.validate_for("blue").is_err());

        let mut invalid = request.clone();
        invalid.version += 1;
        assert!(invalid.validate_for("red").is_err());
        let mut invalid = request.clone();
        invalid.network.clear();
        assert!(invalid.validate_for("").is_err());
        let mut invalid = request.clone();
        invalid.operation = DnsControlOperation::Replace(RegistrySnapshot {
            network: "blue".into(),
            ..snapshot
        });
        assert!(invalid.validate_for("red").is_err());

        let response = DnsControlResponse {
            version: DNS_CONTROL_VERSION,
            request_id: 77,
            network: "red".into(),
            result: DnsControlResult::Applied,
        };
        let bytes = serde_json::to_vec(&response).unwrap();
        let decoded: DnsControlResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, response);
        decoded.validate_for(&request).unwrap();
        for invalid in [
            DnsControlResponse {
                version: DNS_CONTROL_VERSION + 1,
                ..response.clone()
            },
            DnsControlResponse {
                request_id: 78,
                ..response.clone()
            },
            DnsControlResponse {
                network: "blue".into(),
                ..response.clone()
            },
            DnsControlResponse {
                result: DnsControlResult::Stopped,
                ..response.clone()
            },
        ] {
            assert!(invalid.validate_for(&request).is_err());
        }

        let stop = DnsControlRequest {
            operation: DnsControlOperation::Stop,
            ..request
        };
        let bytes = serde_json::to_vec(&stop).unwrap();
        let decoded: DnsControlRequest = serde_json::from_slice(&bytes).unwrap();
        assert!(matches!(
            decoded.validate_for("red").unwrap(),
            ValidatedDnsControlOperation::Stop
        ));
        let stopped = DnsControlResponse {
            result: DnsControlResult::Stopped,
            ..response
        };
        stopped.validate_for(&stop).unwrap();
        let rejected = DnsControlResponse {
            result: DnsControlResult::Rejected {
                message: "invalid registry".into(),
            },
            ..stopped
        };
        let bytes = serde_json::to_vec(&rejected).unwrap();
        let decoded: DnsControlResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, rejected);
        decoded.validate_for(&stop).unwrap();
    }

    #[test]
    fn snapshot_export_requires_a_known_private_dns_scope_without_forwarding() {
        let mut registry = Registry::new();
        registry
            .add_network(
                "open",
                n("open.internal."),
                ForwardingPolicy::AllowZones([n("example.net.")].into_iter().collect()),
            )
            .unwrap();
        assert!(matches!(
            registry.snapshot_for("open"),
            Err(DnsControlError::ForwardingEnabled)
        ));
        assert!(matches!(
            registry.snapshot_for("missing"),
            Err(DnsControlError::Registry(DnsError::UnknownNetwork(_)))
        ));
    }

    #[test]
    fn control_wire_messages_reject_unknown_fields_and_operations() {
        let request = serde_json::json!({
            "version": 1,
            "request_id": 77,
            "network": "red",
            "operation": {"kind": "stop"},
        });
        assert!(serde_json::from_value::<DnsControlRequest>(request.clone()).is_ok());
        for operation in [
            serde_json::json!({"kind": "unknown"}),
            serde_json::json!({"kind": "stop", "extra": true}),
            serde_json::json!({"kind": "replace"}),
        ] {
            let mut invalid = request.clone();
            invalid["operation"] = operation;
            assert!(serde_json::from_value::<DnsControlRequest>(invalid).is_err());
        }
        let mut invalid = request;
        invalid["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<DnsControlRequest>(invalid).is_err());
    }

    #[test]
    fn validates_names_and_zones() {
        assert!(Fqdn::parse("web.prod.internal.").is_ok());
        for bad in ["web.prod", "Web.prod.", "-web.prod.", "web_.prod.", "."] {
            assert!(Fqdn::parse(bad).is_err());
        }
        let mut r = Registry::new();
        r.add_network("prod", n("prod.internal."), ForwardingPolicy::Disabled)
            .unwrap();
        assert!(matches!(
            r.add_endpoint("prod", ep("web", "web.other.", &["10.0.0.2"])),
            Err(DnsError::OutsideZone { .. })
        ));
    }

    #[test]
    fn identical_names_and_overlapping_ips_are_isolated() {
        let mut r = Registry::new();
        for net in ["red", "blue"] {
            r.add_network(net, n("svc.internal."), ForwardingPolicy::Disabled)
                .unwrap();
        }
        r.add_endpoint("red", ep("r", "api.svc.internal.", &["10.0.0.7"]))
            .unwrap();
        r.add_endpoint(
            "blue",
            ep("b", "api.svc.internal.", &["10.0.0.7", "fd00::7"]),
        )
        .unwrap();
        let q = n("api.svc.internal.");
        assert!(r.resolve("red", &q).unwrap().aaaa.is_empty());
        assert_eq!(
            r.resolve("blue", &q).unwrap().aaaa,
            vec!["fd00::7".parse::<Ipv6Addr>().unwrap()]
        );
        assert!(r.resolve("missing", &q).is_err());
    }

    #[test]
    fn lifecycle_has_no_stale_answers_and_failed_update_is_atomic() {
        let mut r = Registry::new();
        r.add_network("net", n("net.internal."), ForwardingPolicy::Disabled)
            .unwrap();
        r.add_endpoint(
            "net",
            ep("one", "old.net.internal.", &["10.0.0.20", "10.0.0.3"]),
        )
        .unwrap();
        r.add_endpoint("net", ep("two", "db.net.internal.", &["10.0.0.9"]))
            .unwrap();
        assert!(matches!(
            r.update_endpoint("net", ep("one", "bad.net.internal.", &["10.0.0.9"])),
            Err(DnsError::AddressConflict { .. })
        ));
        assert_eq!(
            r.resolve("net", &n("old.net.internal.")).unwrap().a,
            vec![
                "10.0.0.3".parse::<Ipv4Addr>().unwrap(),
                "10.0.0.20".parse::<Ipv4Addr>().unwrap()
            ]
        );
        r.update_endpoint("net", ep("one", "new.net.internal.", &["fd00::3"]))
            .unwrap();
        assert!(
            r.resolve("net", &n("old.net.internal."))
                .unwrap()
                .is_empty()
        );
        r.remove_endpoint("net", "one").unwrap();
        assert!(
            r.resolve("net", &n("new.net.internal."))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn teardown_and_forwarding_are_explicit() {
        let mut r = Registry::new();
        r.add_network("closed", n("closed.internal."), ForwardingPolicy::Disabled)
            .unwrap();
        assert!(!r.should_forward("closed", &n("example.com.")).unwrap());
        let allowed = [n("example.com.")].into_iter().collect();
        r.add_network(
            "open",
            n("open.internal."),
            ForwardingPolicy::AllowZones(allowed),
        )
        .unwrap();
        assert!(r.should_forward("open", &n("www.example.com.")).unwrap());
        assert!(!r.should_forward("open", &n("example.net.")).unwrap());
        r.remove_network("closed").unwrap();
        assert!(matches!(
            r.resolve("closed", &n("x.closed.internal.")),
            Err(DnsError::UnknownNetwork(_))
        ));
    }

    #[test]
    fn suffix_forwarding_uses_most_specific_rule_and_never_matches_private_zone() {
        use std::net::SocketAddr;

        let mut registry = Registry::new();
        let rules = vec![
            ForwardingRule {
                zone: n("example.net."),
                upstreams: vec!["192.0.2.53:53".parse::<SocketAddr>().unwrap()],
                validate_dnssec: false,
            },
            ForwardingRule {
                zone: n("internal.example.net."),
                upstreams: vec!["[2001:db8::53]:5353".parse::<SocketAddr>().unwrap()],
                validate_dnssec: true,
            },
        ];
        registry
            .add_network("prod", n("svc.internal."), ForwardingPolicy::Rules(rules))
            .unwrap();

        assert_eq!(
            registry
                .forwarding_upstreams("prod", &n("www.example.net."))
                .unwrap(),
            Some(vec!["192.0.2.53:53".parse().unwrap()])
        );
        assert_eq!(
            registry
                .forwarding_settings("prod", &n("db.internal.example.net."))
                .unwrap(),
            Some(ForwardingSettings {
                upstreams: vec!["[2001:db8::53]:5353".parse().unwrap()],
                validate_dnssec: true,
            })
        );
        assert_eq!(
            registry
                .forwarding_upstreams("prod", &n("missing.svc.internal."))
                .unwrap(),
            None
        );
        assert_eq!(
            registry
                .forwarding_upstreams("prod", &n("www.example.org."))
                .unwrap(),
            None
        );
    }

    #[test]
    fn dns_snapshots_preserve_forwarding_and_accept_legacy_disabled_shape() {
        use std::net::SocketAddr;

        let mut registry = Registry::new();
        registry
            .add_network(
                "prod",
                n("svc.internal."),
                ForwardingPolicy::Rules(vec![ForwardingRule {
                    zone: n("example.net."),
                    upstreams: vec!["192.0.2.53:53".parse::<SocketAddr>().unwrap()],
                    validate_dnssec: true,
                }]),
            )
            .unwrap();
        let snapshot = registry.snapshot_for("prod").unwrap();
        assert_eq!(snapshot.version, 2);
        let rebuilt = Registry::from_snapshot(&snapshot).unwrap();
        assert_eq!(
            rebuilt
                .forwarding_settings("prod", &n("www.example.net."))
                .unwrap(),
            Some(ForwardingSettings {
                upstreams: vec!["192.0.2.53:53".parse().unwrap()],
                validate_dnssec: true,
            })
        );

        let legacy: RegistrySnapshot = serde_json::from_str(
            r#"{"version":1,"network":"legacy","zone":"svc.internal.","endpoints":[]}"#,
        )
        .unwrap();
        let legacy_registry = Registry::from_snapshot(&legacy).unwrap();
        assert_eq!(
            legacy_registry
                .forwarding_upstreams("legacy", &n("www.example.net."))
                .unwrap(),
            None
        );
    }

    #[test]
    fn snapshot_rejects_ipv4_mapped_ipv6_forwarding_upstream() {
        let mut snapshot = snapshot_fixture();
        snapshot.forwarding.push(DnsForwardingSnapshot {
            zone: "example.net".into(),
            upstreams: vec!["[::ffff:192.0.2.53]:53".parse().unwrap()],
            validate_dnssec: false,
        });
        assert!(matches!(
            Registry::from_snapshot(&snapshot),
            Err(DnsControlError::Registry(DnsError::InvalidForwardingRule(
                _
            )))
        ));
    }
}
