//! Network-scoped private DNS registry primitives.
//!
//! This is a registry layer for a future server adapter, not a DNS packet codec.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use thiserror::Error;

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

/// Forwarding requires an explicit policy and is never performed by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardingPolicy {
    Disabled,
    AllowZones(BTreeSet<Fqdn>),
}

impl ForwardingPolicy {
    fn allows(&self, name: &Fqdn) -> bool {
        match self {
            Self::Disabled => false,
            Self::AllowZones(zones) => zones.iter().any(|z| name.is_within(z)),
        }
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
        if let Some(owner) = state.owners.get(address) {
            if Some(owner.as_str()) != replacing {
                return Err(DnsError::AddressConflict {
                    network: network.into(),
                    address: *address,
                    owner: owner.clone(),
                });
            }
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
}
