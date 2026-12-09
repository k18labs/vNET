//! Shared vNET domain types and security-sensitive validation.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, str::FromStr};
use thiserror::Error;

pub const API_VERSION: &str = "v1";

/// Stable hash used for local namespace/link names and transit addresses.
pub fn dataplane_hash(parts: &[&str]) -> u64 {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    u64::from_be_bytes(
        hash.finalize()[..8]
            .try_into()
            .expect("fixed digest length"),
    )
}

/// Number of distinct /31 point-to-point links in the router's 169.254.0.0/16.
pub const IPV4_TRANSIT_SLOTS: u16 = 32_768;

pub fn ipv4_transit_slot(endpoint_id: &str) -> u16 {
    (dataplane_hash(&[endpoint_id]) % u64::from(IPV4_TRANSIT_SLOTS)) as u16
}

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error(
        "invalid name `{0}`: use 1-63 lowercase letters, digits, or hyphens; start and end with a letter or digit"
    )]
    InvalidName(String),
    #[error("network CIDR {0} must be an IPv4 or IPv6 network address (host bits clear)")]
    HostBits(IpNet),
    #[error("network CIDR {network} overlaps vNET's reserved local link prefix {reserved}")]
    ReservedPrefix { network: IpNet, reserved: IpNet },
    #[error("subnet {subnet} is outside network {network}")]
    SubnetOutside { subnet: IpNet, network: IpNet },
    #[error("subnets {first} and {second} overlap")]
    Overlap { first: IpNet, second: IpNet },
    #[error("duplicate subnet name `{0}`")]
    DuplicateSubnet(String),
    #[error("duplicate policy name `{0}`")]
    DuplicatePolicy(String),
    #[error("invalid DNS domain `{0}`: use lowercase DNS labels separated by dots")]
    InvalidDnsDomain(String),
    #[error("policy `{0}` references an unknown subnet")]
    UnknownSubnet(String),
    #[error("policy `{0}` must specify at least one port")]
    EmptyPorts(String),
    #[error("policy `{0}` contains an invalid port (valid ports are 1-65535)")]
    InvalidPort(String),
    #[error("address {address} is outside subnet {subnet}")]
    AddressOutside { address: IpAddr, subnet: IpNet },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub network: NetworkSpec,
    #[serde(default)]
    pub subnets: Vec<SubnetSpec>,
    #[serde(default)]
    pub policies: Vec<PolicySpec>,
    #[serde(default)]
    pub dns: Option<DnsSpec>,
    #[serde(default)]
    pub gateway: Option<GatewaySpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSpec {
    pub name: String,
    pub cidr: IpNet,
    #[serde(default = "default_policy")]
    pub default_policy: String,
    #[serde(default = "default_encryption")]
    pub encryption: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubnetSpec {
    pub name: String,
    pub cidr: IpNet,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    pub name: String,
    pub source: String,
    pub destination: String,
    pub protocol: Protocol,
    #[serde(default)]
    pub ports: Vec<u16>,
    pub action: PolicyAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSpec {
    pub enabled: bool,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySpec {
    pub enabled: bool,
    #[serde(default)]
    pub nat: bool,
}

fn default_policy() -> String {
    "deny".into()
}
fn default_encryption() -> String {
    "wireguard".into()
}

pub fn validate_name(name: &str) -> Result<(), ValidationError> {
    let bytes = name.as_bytes();
    let starts_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let allowed = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    let ends_ok = bytes
        .last()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !bytes.is_empty() && bytes.len() <= 63 && starts_ok && allowed && ends_ok {
        Ok(())
    } else {
        Err(ValidationError::InvalidName(name.into()))
    }
}

pub fn validate_config(config: &NetworkConfig) -> Result<(), ValidationError> {
    validate_name(&config.network.name)?;
    if config.network.default_policy != "deny" {
        return Err(ValidationError::InvalidName(
            "default_policy must be deny".into(),
        ));
    }
    if config.network.encryption != "wireguard" {
        return Err(ValidationError::InvalidName(
            "encryption must be wireguard".into(),
        ));
    }
    let net = config.network.cidr;
    if net.trunc() != net {
        return Err(ValidationError::HostBits(net));
    }
    for reserved in [
        IpNet::from_str("169.254.0.0/16").expect("static IPv4 link prefix"),
        IpNet::from_str("fd42:6b18:0:ffff::/64").expect("static IPv6 link prefix"),
    ] {
        let overlaps = match (net, reserved) {
            (IpNet::V4(a), IpNet::V4(b)) => a.contains(&b.network()) || b.contains(&a.network()),
            (IpNet::V6(a), IpNet::V6(b)) => a.contains(&b.network()) || b.contains(&a.network()),
            _ => false,
        };
        if overlaps {
            return Err(ValidationError::ReservedPrefix {
                network: net,
                reserved,
            });
        }
    }
    let mut names = HashSet::new();
    for subnet in &config.subnets {
        validate_name(&subnet.name)?;
        if !names.insert(subnet.name.as_str()) {
            return Err(ValidationError::DuplicateSubnet(subnet.name.clone()));
        }
        if subnet.cidr.trunc() != subnet.cidr {
            return Err(ValidationError::HostBits(subnet.cidr));
        }
        if !net.contains(&subnet.cidr.network()) || !net.contains(&subnet.cidr.broadcast()) {
            return Err(ValidationError::SubnetOutside {
                subnet: subnet.cidr,
                network: net,
            });
        }
    }
    for (i, left) in config.subnets.iter().enumerate() {
        for right in config.subnets.iter().skip(i + 1) {
            if left.cidr.contains(&right.cidr.network())
                || right.cidr.contains(&left.cidr.network())
            {
                return Err(ValidationError::Overlap {
                    first: left.cidr,
                    second: right.cidr,
                });
            }
        }
    }
    if let Some(dns) = &config.dns {
        validate_dns_domain(&dns.domain)?;
    }
    let mut policy_names = HashSet::new();
    for policy in &config.policies {
        validate_name(&policy.name)?;
        if !policy_names.insert(policy.name.as_str()) {
            return Err(ValidationError::DuplicatePolicy(policy.name.clone()));
        }
        for endpoint in [&policy.source, &policy.destination] {
            if !names.contains(endpoint.as_str()) {
                return Err(ValidationError::UnknownSubnet(endpoint.clone()));
            }
        }
        match policy.protocol {
            Protocol::Tcp | Protocol::Udp if policy.ports.is_empty() => {
                return Err(ValidationError::EmptyPorts(policy.name.clone()));
            }
            Protocol::Icmp | Protocol::Any if !policy.ports.is_empty() => {
                return Err(ValidationError::InvalidPort(policy.name.clone()));
            }
            _ => {}
        }
        if policy.ports.contains(&0) {
            return Err(ValidationError::InvalidPort(policy.name.clone()));
        }
    }
    Ok(())
}

fn validate_dns_domain(domain: &str) -> Result<(), ValidationError> {
    let value = domain.strip_suffix('.').unwrap_or(domain);
    if value.is_empty()
        || value.len() > 253
        || !value.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        })
    {
        return Err(ValidationError::InvalidDnsDomain(domain.into()));
    }
    Ok(())
}

pub fn address_in_subnet(address: IpAddr, subnet: IpNet) -> Result<(), ValidationError> {
    if subnet.contains(&address) {
        Ok(())
    } else {
        Err(ValidationError::AddressOutside { address, subnet })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyResult {
    pub network: String,
    pub revision: i64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: String,
    pub network: String,
    pub subnet: String,
    pub name: String,
    pub address: IpAddr,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn config() -> NetworkConfig {
        NetworkConfig {
            network: NetworkSpec {
                name: "production".into(),
                cidr: IpNet::from_str("10.100.0.0/16").unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![
                SubnetSpec {
                    name: "frontend".into(),
                    cidr: IpNet::from_str("10.100.1.0/24").unwrap(),
                },
                SubnetSpec {
                    name: "backend".into(),
                    cidr: IpNet::from_str("10.100.2.0/24").unwrap(),
                },
            ],
            policies: vec![],
            dns: None,
            gateway: None,
        }
    }

    #[test]
    fn accepts_nested_non_overlapping_subnets() {
        assert!(validate_config(&config()).is_ok());
    }

    #[test]
    fn validates_dns_domain_labels() {
        let mut c = config();
        c.dns = Some(DnsSpec {
            enabled: true,
            domain: "production.vnet.internal".into(),
        });
        assert!(validate_config(&c).is_ok());
        c.dns.as_mut().unwrap().domain.push('.');
        assert!(validate_config(&c).is_ok());

        for domain in [
            "",
            ".",
            "production..internal",
            "Production.internal",
            "bad_label.internal",
            "-bad.internal",
            "bad-.internal",
            "café.internal",
        ] {
            c.dns.as_mut().unwrap().domain = domain.into();
            assert!(matches!(
                validate_config(&c),
                Err(ValidationError::InvalidDnsDomain(_))
            ));
        }
    }

    #[test]
    fn rejects_overlapping_subnets() {
        let mut c = config();
        c.subnets[1].cidr = IpNet::from_str("10.100.1.128/25").unwrap();
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::Overlap { .. })
        ));
    }

    #[test]
    fn rejects_subnet_outside_network() {
        let mut c = config();
        c.subnets[1].cidr = IpNet::from_str("10.101.0.0/24").unwrap();
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::SubnetOutside { .. })
        ));
    }

    #[test]
    fn rejects_reserved_local_link_ranges() {
        let mut c = config();
        c.network.cidr = IpNet::from_str("169.254.0.0/16").unwrap();
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::ReservedPrefix { .. })
        ));
        c.network.cidr = IpNet::from_str("fd42:6b18:0:ffff::/64").unwrap();
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::ReservedPrefix { .. })
        ));
    }

    #[test]
    fn rejects_duplicate_policy_names() {
        let mut c = config();
        let policy = PolicySpec {
            name: "https".into(),
            source: "frontend".into(),
            destination: "backend".into(),
            protocol: Protocol::Tcp,
            ports: vec![443],
            action: PolicyAction::Allow,
        };
        c.policies = vec![policy.clone(), policy];
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::DuplicatePolicy(_))
        ));
    }

    #[test]
    fn rejects_uppercase_or_unsafe_names() {
        assert!(validate_name("Bad_Name").is_err());
        assert!(validate_name("-bad").is_err());
        assert!(validate_name("ok-1").is_ok());
    }
}
