//! Shared vNET domain types and security-sensitive validation.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};
use thiserror::Error;

pub const API_VERSION: &str = "v1";
/// Version of the declarative network configuration format.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

fn default_config_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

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
/// Maximum configured subnets in one network. Pairwise overlap validation is quadratic.
pub const MAX_SUBNETS_PER_NETWORK: usize = 256;
/// Maximum same-network policy rules in one network configuration.
pub const MAX_POLICIES_PER_NETWORK: usize = 1_024;
/// Maximum directly peered policy rules in one network configuration.
pub const MAX_PEERING_POLICIES_PER_NETWORK: usize = 1_024;
/// Maximum combined ingress and egress rules in one network configuration.
pub const MAX_GATEWAY_RULES_PER_NETWORK: usize = 1_024;
/// Maximum port selectors in a single policy or egress rule.
pub const MAX_PORTS_PER_RULE: usize = 1_024;
pub const MAX_DNS_FORWARDING_RULES: usize = 32;
pub const MAX_DNS_FORWARDING_UPSTREAMS: usize = 4;
/// Stable router-local DNS targets for clients without per-endpoint DNS data
/// in their attachment protocol (currently Docker's remote network driver).
pub const DOCKER_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
pub const DOCKER_DNS_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x53);

pub fn ipv4_transit_slot(endpoint_id: &str) -> u16 {
    (dataplane_hash(&[endpoint_id]) % u64::from(IPV4_TRANSIT_SLOTS)) as u16
}

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("resource `{resource}` exceeds the configured limit of {limit}")]
    ResourceLimitExceeded {
        resource: &'static str,
        limit: usize,
    },
    #[error(
        "invalid name `{0}`: use 1-63 lowercase letters, digits, or hyphens; start and end with a letter or digit"
    )]
    InvalidName(String),
    #[error("network CIDR {0} must be an IPv4 or IPv6 network address (host bits clear)")]
    HostBits(IpNet),
    #[error("network CIDR {network} overlaps vNET's reserved local link prefix {reserved}")]
    ReservedPrefix { network: IpNet, reserved: IpNet },
    #[error("subnet {subnet} contains reserved Docker DNS service address {address}")]
    ReservedDockerDnsAddress { subnet: IpNet, address: IpAddr },
    #[error("subnet {subnet} is outside network {network}")]
    SubnetOutside { subnet: IpNet, network: IpNet },
    #[error("subnets {first} and {second} overlap")]
    Overlap { first: IpNet, second: IpNet },
    #[error("duplicate subnet name `{0}`")]
    DuplicateSubnet(String),
    #[error("duplicate policy name `{0}`")]
    DuplicatePolicy(String),
    #[error("duplicate peering policy name `{0}`")]
    DuplicatePeeringPolicy(String),
    #[error("peering policy `{0}` must connect this network to one different network")]
    InvalidPeeringPolicyNetworks(String),
    #[error("peering policy `{policy}` has an invalid {side} endpoint ID")]
    InvalidPeeringPolicyEndpointId { policy: String, side: &'static str },
    #[error("duplicate gateway egress rule `{0}`")]
    DuplicateEgressRule(String),
    #[error("invalid gateway configuration: {0}")]
    InvalidGateway(String),
    #[error("invalid DNS domain `{0}`: use lowercase DNS labels separated by dots")]
    InvalidDnsDomain(String),
    #[error("invalid DNS forwarding rule: {0}")]
    InvalidDnsForwarding(String),
    #[error("policy `{0}` references an unknown subnet")]
    UnknownSubnet(String),
    #[error("policy `{policy}` has an invalid {side} endpoint ID")]
    InvalidPolicyEndpointId { policy: String, side: &'static str },
    #[error("policy `{0}` must specify at least one port")]
    EmptyPorts(String),
    #[error("policy `{0}` contains an invalid port (valid ports are 1-65535)")]
    InvalidPort(String),
    #[error("address {address} is outside subnet {subnet}")]
    AddressOutside { address: IpAddr, subnet: IpNet },
}

#[derive(Debug, Clone)]
pub struct NetworkConfig {
    pub network: NetworkSpec,
    pub subnets: Vec<SubnetSpec>,
    pub policies: Vec<PolicySpec>,
    pub peering_policies: Vec<PeeringPolicySpec>,
    pub dns: Option<DnsSpec>,
    pub gateway: Option<GatewaySpec>,
}

// Keep schema_version at the serialized boundary so adding versioning does not
// force every in-process NetworkConfig constructor to carry wire-format state.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkConfigDocument {
    #[serde(default = "default_config_schema_version")]
    schema_version: u32,
    network: NetworkSpec,
    #[serde(default)]
    subnets: Vec<SubnetSpec>,
    #[serde(default)]
    policies: Vec<PolicySpec>,
    #[serde(default)]
    peering_policies: Vec<PeeringPolicySpec>,
    #[serde(default)]
    dns: Option<DnsSpec>,
    #[serde(default)]
    gateway: Option<GatewaySpec>,
}

impl Serialize for NetworkConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        NetworkConfigDocument {
            schema_version: CONFIG_SCHEMA_VERSION,
            network: self.network.clone(),
            subnets: self.subnets.clone(),
            policies: self.policies.clone(),
            peering_policies: self.peering_policies.clone(),
            dns: self.dns.clone(),
            gateway: self.gateway.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NetworkConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let document = NetworkConfigDocument::deserialize(deserializer)?;
        if document.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(serde::de::Error::custom(format!(
                "unsupported network config schema_version {}; this vNET build supports {}",
                document.schema_version, CONFIG_SCHEMA_VERSION
            )));
        }
        Ok(Self {
            network: document.network,
            subnets: document.subnets,
            policies: document.policies,
            peering_policies: document.peering_policies,
            dns: document.dns,
            gateway: document.gateway,
        })
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_endpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_endpoint_id: Option<String>,
    pub protocol: Protocol,
    #[serde(default)]
    pub ports: Vec<u16>,
    pub action: PolicyAction,
}

/// A directional rule between a subnet in this network and one directly
/// peered network. Exactly one endpoint network must match the local network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeeringPolicySpec {
    pub name: String,
    pub source_network: String,
    pub source_subnet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_endpoint_id: Option<String>,
    pub destination_network: String,
    pub destination_subnet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_endpoint_id: Option<String>,
    pub protocol: Protocol,
    #[serde(default)]
    pub ports: Vec<u16>,
    pub action: PolicyAction,
}

/// The least-privilege endpoint inventory needed to compile peering policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeeringEndpointSpec {
    pub id: String,
    pub subnet: String,
    pub address: IpAddr,
}

/// The policy-relevant portion of a directly connected network snapshot.
#[derive(Debug, Clone)]
pub struct PeeringNetworkSpec {
    pub network: String,
    pub subnets: Vec<SubnetSpec>,
    pub endpoints: Vec<PeeringEndpointSpec>,
    pub policies: Vec<PeeringPolicySpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSpec {
    pub enabled: bool,
    pub domain: String,
    #[serde(default)]
    pub forwarding: Vec<DnsForwardingRuleSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsForwardingRuleSpec {
    pub zone: String,
    pub upstreams: Vec<SocketAddr>,
    #[serde(default)]
    pub validate_dnssec: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySpec {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_identity: Option<String>,
    #[serde(default)]
    pub nat: bool,
    #[serde(default)]
    pub uplink_interface: Option<String>,
    #[serde(default)]
    pub egress: Vec<EgressRuleSpec>,
    // Preserve the serialized shape of egress-only gateways for older agents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ingress: Vec<IngressRuleSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRuleSpec {
    pub endpoint: String,
    pub external_address: IpAddr,
    pub protocol: Protocol,
    pub external_port: u16,
    pub target_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRuleSpec {
    pub name: String,
    pub source: String,
    pub destination: IpNet,
    pub protocol: Protocol,
    #[serde(default)]
    pub ports: Vec<u16>,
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
    validate_config_resource_limits(config)?;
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
        validate_dns_forwarding(&dns.forwarding)?;
        if dns.enabled {
            for subnet in &config.subnets {
                for address in [IpAddr::V4(DOCKER_DNS_IPV4), IpAddr::V6(DOCKER_DNS_IPV6)] {
                    if subnet.cidr.contains(&address) {
                        return Err(ValidationError::ReservedDockerDnsAddress {
                            subnet: subnet.cidr,
                            address,
                        });
                    }
                }
            }
        }
    }
    if let Some(gateway) = &config.gateway {
        validate_gateway(gateway, config)?;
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
        for (side, endpoint_id) in [
            ("source", &policy.source_endpoint_id),
            ("destination", &policy.destination_endpoint_id),
        ] {
            if endpoint_id.as_ref().is_some_and(|id| {
                id.len() != 32
                    || !id
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }) {
                return Err(ValidationError::InvalidPolicyEndpointId {
                    policy: policy.name.clone(),
                    side,
                });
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
    let mut peering_policy_names = HashSet::new();
    for policy in &config.peering_policies {
        validate_name(&policy.name)?;
        validate_name(&policy.source_network)?;
        validate_name(&policy.source_subnet)?;
        validate_name(&policy.destination_network)?;
        validate_name(&policy.destination_subnet)?;
        if !peering_policy_names.insert(policy.name.as_str()) {
            return Err(ValidationError::DuplicatePeeringPolicy(policy.name.clone()));
        }
        for (side, endpoint_id) in [
            ("source", &policy.source_endpoint_id),
            ("destination", &policy.destination_endpoint_id),
        ] {
            if endpoint_id.as_ref().is_some_and(|id| {
                id.len() != 32
                    || !id
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }) {
                return Err(ValidationError::InvalidPeeringPolicyEndpointId {
                    policy: policy.name.clone(),
                    side,
                });
            }
        }
        let source_is_local = policy.source_network == config.network.name;
        let destination_is_local = policy.destination_network == config.network.name;
        if source_is_local == destination_is_local
            || policy.source_network == policy.destination_network
        {
            return Err(ValidationError::InvalidPeeringPolicyNetworks(
                policy.name.clone(),
            ));
        }
        let local_subnet = if source_is_local {
            &policy.source_subnet
        } else {
            &policy.destination_subnet
        };
        if !names.contains(local_subnet.as_str()) {
            return Err(ValidationError::UnknownSubnet(local_subnet.clone()));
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

fn validate_config_resource_limits(config: &NetworkConfig) -> Result<(), ValidationError> {
    for (resource, count, limit) in [
        (
            "subnets_per_network",
            config.subnets.len(),
            MAX_SUBNETS_PER_NETWORK,
        ),
        (
            "policies_per_network",
            config.policies.len(),
            MAX_POLICIES_PER_NETWORK,
        ),
        (
            "peering_policies_per_network",
            config.peering_policies.len(),
            MAX_PEERING_POLICIES_PER_NETWORK,
        ),
    ] {
        if count > limit {
            return Err(ValidationError::ResourceLimitExceeded { resource, limit });
        }
    }

    if let Some(dns) = &config.dns
        && dns.forwarding.len() > MAX_DNS_FORWARDING_RULES
    {
        return Err(ValidationError::ResourceLimitExceeded {
            resource: "DNS forwarding rules",
            limit: MAX_DNS_FORWARDING_RULES,
        });
    }

    if let Some(gateway) = &config.gateway {
        let count = gateway.ingress.len().saturating_add(gateway.egress.len());
        if count > MAX_GATEWAY_RULES_PER_NETWORK {
            return Err(ValidationError::ResourceLimitExceeded {
                resource: "gateway_rules_per_network",
                limit: MAX_GATEWAY_RULES_PER_NETWORK,
            });
        }
        for rule in &gateway.egress {
            if rule.ports.len() > MAX_PORTS_PER_RULE {
                return Err(ValidationError::ResourceLimitExceeded {
                    resource: "ports_per_rule",
                    limit: MAX_PORTS_PER_RULE,
                });
            }
        }
    }

    if config
        .policies
        .iter()
        .any(|policy| policy.ports.len() > MAX_PORTS_PER_RULE)
        || config
            .peering_policies
            .iter()
            .any(|policy| policy.ports.len() > MAX_PORTS_PER_RULE)
    {
        return Err(ValidationError::ResourceLimitExceeded {
            resource: "ports_per_rule",
            limit: MAX_PORTS_PER_RULE,
        });
    }

    Ok(())
}

fn validate_gateway(gateway: &GatewaySpec, config: &NetworkConfig) -> Result<(), ValidationError> {
    if !gateway.enabled {
        if gateway.nat
            || gateway.node_identity.is_some()
            || gateway.uplink_interface.is_some()
            || !gateway.egress.is_empty()
            || !gateway.ingress.is_empty()
        {
            return Err(ValidationError::InvalidGateway(
                "disabled gateway must not retain NAT, uplink, egress, or ingress settings".into(),
            ));
        }
        return Ok(());
    }

    let uplink = gateway.uplink_interface.as_deref().ok_or_else(|| {
        ValidationError::InvalidGateway("enabled gateway requires an uplink interface".into())
    })?;
    if let Some(node) = gateway.node_identity.as_deref()
        && (node.is_empty()
            || node.len() > 512
            || !node.bytes().all(|byte| byte.is_ascii_graphic()))
    {
        return Err(ValidationError::InvalidGateway(
            "gateway node identity must be 1 to 512 printable ASCII characters".into(),
        ));
    }
    if !gateway.ingress.is_empty() && gateway.node_identity.is_none() {
        return Err(ValidationError::InvalidGateway(
            "ingress requires an explicit gateway node identity".into(),
        ));
    }
    if uplink.is_empty()
        || uplink.len() > 15
        || uplink == "."
        || uplink == ".."
        || !uplink
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(ValidationError::InvalidGateway(format!(
            "invalid Linux uplink interface name `{uplink}`"
        )));
    }
    if gateway.egress.is_empty() && gateway.ingress.is_empty() {
        return Err(ValidationError::InvalidGateway(
            "enabled gateway requires at least one explicit egress or ingress rule".into(),
        ));
    }

    let mut names = HashSet::new();
    let mut rule_keys = HashSet::new();
    for rule in &gateway.egress {
        validate_name(&rule.name)?;
        if !names.insert(rule.name.as_str()) {
            return Err(ValidationError::DuplicateEgressRule(rule.name.clone()));
        }
        let Some(source) = config
            .subnets
            .iter()
            .find(|subnet| subnet.name == rule.source)
        else {
            return Err(ValidationError::UnknownSubnet(rule.source.clone()));
        };
        let source_is_v4 = matches!(source.cidr, IpNet::V4(_));
        let destination_is_v4 = matches!(rule.destination, IpNet::V4(_));
        if source_is_v4 != destination_is_v4 {
            return Err(ValidationError::InvalidGateway(format!(
                "egress rule `{}` source and destination must use the same address family",
                rule.name
            )));
        }
        if source_is_v4 && !gateway.nat {
            return Err(ValidationError::InvalidGateway(format!(
                "IPv4 egress rule `{}` requires NAT to be explicitly enabled",
                rule.name
            )));
        }
        if rule.destination.trunc() != rule.destination {
            return Err(ValidationError::HostBits(rule.destination));
        }
        if !rule_keys.insert((
            rule.source.as_str(),
            rule.destination,
            rule.protocol,
            &rule.ports,
        )) {
            return Err(ValidationError::DuplicateEgressRule(rule.name.clone()));
        }
        match rule.protocol {
            Protocol::Tcp | Protocol::Udp if rule.ports.is_empty() => {
                return Err(ValidationError::EmptyPorts(rule.name.clone()));
            }
            Protocol::Icmp | Protocol::Any if !rule.ports.is_empty() => {
                return Err(ValidationError::InvalidPort(rule.name.clone()));
            }
            _ => {}
        }
        if rule.ports.contains(&0) {
            return Err(ValidationError::InvalidPort(rule.name.clone()));
        }
    }
    validate_ingress(&gateway.ingress, config.network.cidr)
}

fn validate_ingress(rules: &[IngressRuleSpec], network: IpNet) -> Result<(), ValidationError> {
    let mut external_tuples = HashSet::new();
    for rule in rules {
        validate_name(&rule.endpoint)?;
        let address = rule.external_address;
        if address.is_ipv4() != matches!(network, IpNet::V4(_)) {
            return Err(ValidationError::InvalidGateway(format!(
                "ingress external address `{address}` must use the same address family as network `{network}`"
            )));
        }
        if address.is_unspecified()
            || address.is_multicast()
            || address.is_loopback()
            || matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
            || matches!(address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
        {
            return Err(ValidationError::InvalidGateway(format!(
                "ingress external address `{address}` must be a non-loopback unicast address"
            )));
        }
        if !matches!(rule.protocol, Protocol::Tcp | Protocol::Udp) {
            return Err(ValidationError::InvalidGateway(
                "ingress protocol must be TCP or UDP".into(),
            ));
        }
        if rule.external_port == 0 || rule.target_port == 0 {
            return Err(ValidationError::InvalidGateway(
                "ingress external and target ports must be nonzero".into(),
            ));
        }
        if !external_tuples.insert((address, rule.protocol, rule.external_port)) {
            return Err(ValidationError::InvalidGateway(format!(
                "duplicate ingress exposure for {address} port {} ({:?})",
                rule.external_port, rule.protocol
            )));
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

fn validate_dns_forwarding(rules: &[DnsForwardingRuleSpec]) -> Result<(), ValidationError> {
    let mut zones = HashSet::new();
    for rule in rules {
        validate_dns_domain(&rule.zone).map_err(|_| {
            ValidationError::InvalidDnsForwarding(format!(
                "zone `{}` is not a valid DNS suffix",
                rule.zone
            ))
        })?;
        let zone = rule.zone.strip_suffix('.').unwrap_or(&rule.zone);
        if !zones.insert(zone) {
            return Err(ValidationError::InvalidDnsForwarding(format!(
                "duplicate zone `{}`",
                rule.zone
            )));
        }
        if rule.upstreams.is_empty() || rule.upstreams.len() > MAX_DNS_FORWARDING_UPSTREAMS {
            return Err(ValidationError::InvalidDnsForwarding(format!(
                "zone `{}` must have 1 to {} upstreams",
                rule.zone, MAX_DNS_FORWARDING_UPSTREAMS
            )));
        }
        for upstream in &rule.upstreams {
            let address = upstream.ip();
            let non_unicast = address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
                || matches!(address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some());
            if upstream.port() == 0 || non_unicast {
                return Err(ValidationError::InvalidDnsForwarding(format!(
                    "upstream `{upstream}` must use a nonzero port and a unicast address"
                )));
            }
        }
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointAttachment {
    #[default]
    Namespace,
    Docker,
    VmTap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: String,
    pub network: String,
    pub subnet: String,
    pub name: String,
    pub address: IpAddr,
    #[serde(default)]
    pub attachment: EndpointAttachment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_uuid: Option<String>,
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
            peering_policies: vec![],
            dns: None,
            gateway: None,
        }
    }

    fn ipv6_config() -> NetworkConfig {
        let mut config = config();
        config.network.cidr = IpNet::from_str("fd42:1::/32").unwrap();
        config.subnets = vec![
            SubnetSpec {
                name: "frontend".into(),
                cidr: IpNet::from_str("fd42:1:1::/64").unwrap(),
            },
            SubnetSpec {
                name: "backend".into(),
                cidr: IpNet::from_str("fd42:1:2::/64").unwrap(),
            },
        ];
        config
    }

    #[test]
    fn network_configuration_limits_accept_the_boundary_and_reject_the_first_excess() {
        fn assert_limit_error(config: &NetworkConfig, resource: &str, limit: usize) {
            match validate_config(config) {
                Err(ValidationError::ResourceLimitExceeded {
                    resource: actual_resource,
                    limit: actual_limit,
                }) => {
                    assert_eq!(actual_resource, resource);
                    assert_eq!(actual_limit, limit);
                }
                result => panic!("expected resource limit error, got {result:?}"),
            }
        }

        fn subnets(count: usize) -> Vec<SubnetSpec> {
            (0..count)
                .map(|index| SubnetSpec {
                    name: if index == 0 {
                        "frontend".into()
                    } else {
                        format!("subnet-{index}")
                    },
                    cidr: format!("10.{}.{}.0/24", 1 + index / 256, index % 256)
                        .parse()
                        .unwrap(),
                })
                .collect()
        }

        fn policy(name: String) -> PolicySpec {
            PolicySpec {
                name,
                source: "frontend".into(),
                destination: "frontend".into(),
                source_endpoint_id: None,
                destination_endpoint_id: None,
                protocol: Protocol::Tcp,
                ports: vec![443],
                action: PolicyAction::Allow,
            }
        }

        fn peering_policy(name: String) -> PeeringPolicySpec {
            PeeringPolicySpec {
                name,
                source_network: "production".into(),
                source_subnet: "frontend".into(),
                source_endpoint_id: None,
                destination_network: "analytics".into(),
                destination_subnet: "other".into(),
                destination_endpoint_id: None,
                protocol: Protocol::Tcp,
                ports: vec![443],
                action: PolicyAction::Allow,
            }
        }

        fn ingress(port: usize) -> IngressRuleSpec {
            IngressRuleSpec {
                endpoint: "frontend".into(),
                external_address: "192.0.2.42".parse().unwrap(),
                protocol: Protocol::Tcp,
                external_port: port as u16,
                target_port: 8080,
            }
        }

        fn configured() -> NetworkConfig {
            let mut config = config();
            config.network.cidr = "10.0.0.0/8".parse().unwrap();
            config.subnets = subnets(MAX_SUBNETS_PER_NETWORK);
            config
        }

        let mut config = configured();
        assert!(validate_config(&config).is_ok());
        config.subnets = subnets(MAX_SUBNETS_PER_NETWORK + 1);
        assert_limit_error(&config, "subnets_per_network", MAX_SUBNETS_PER_NETWORK);

        let mut config = configured();
        config.policies = (0..MAX_POLICIES_PER_NETWORK)
            .map(|index| policy(format!("policy-{index}")))
            .collect();
        assert!(validate_config(&config).is_ok());
        config
            .policies
            .push(policy(format!("policy-{}", MAX_POLICIES_PER_NETWORK)));
        assert_limit_error(&config, "policies_per_network", MAX_POLICIES_PER_NETWORK);

        let mut config = configured();
        config.peering_policies = (0..MAX_PEERING_POLICIES_PER_NETWORK)
            .map(|index| peering_policy(format!("peer-{index}")))
            .collect();
        assert!(validate_config(&config).is_ok());
        config.peering_policies.push(peering_policy(format!(
            "peer-{}",
            MAX_PEERING_POLICIES_PER_NETWORK
        )));
        assert_limit_error(
            &config,
            "peering_policies_per_network",
            MAX_PEERING_POLICIES_PER_NETWORK,
        );

        let mut config = configured();
        config.gateway = Some(GatewaySpec {
            enabled: true,
            node_identity: Some("node-a".into()),
            nat: true,
            uplink_interface: Some("eth0".into()),
            egress: vec![],
            ingress: (1..=MAX_GATEWAY_RULES_PER_NETWORK).map(ingress).collect(),
        });
        assert!(validate_config(&config).is_ok());
        config
            .gateway
            .as_mut()
            .unwrap()
            .egress
            .push(EgressRuleSpec {
                name: "egress-one".into(),
                source: "frontend".into(),
                destination: "0.0.0.0/0".parse().unwrap(),
                protocol: Protocol::Tcp,
                ports: vec![443],
            });
        assert_limit_error(
            &config,
            "gateway_rules_per_network",
            MAX_GATEWAY_RULES_PER_NETWORK,
        );

        let mut config = configured();
        let mut ports: Vec<u16> = (1..=MAX_PORTS_PER_RULE as u16).collect();
        config.policies = vec![policy("ports".into())];
        config.policies[0].ports.clone_from(&ports);
        assert!(validate_config(&config).is_ok());
        ports.push(MAX_PORTS_PER_RULE as u16 + 1);
        config.policies[0].ports = ports;
        assert_limit_error(&config, "ports_per_rule", MAX_PORTS_PER_RULE);

        let excessive_ports: Vec<u16> = (1..=MAX_PORTS_PER_RULE as u16 + 1).collect();
        let mut config = configured();
        let mut peer = peering_policy("peer-ports".into());
        peer.ports.clone_from(&excessive_ports);
        config.peering_policies = vec![peer];
        assert_limit_error(&config, "ports_per_rule", MAX_PORTS_PER_RULE);

        let mut config = configured();
        config.gateway = Some(GatewaySpec {
            enabled: true,
            node_identity: None,
            nat: true,
            uplink_interface: Some("eth0".into()),
            ingress: vec![],
            egress: vec![EgressRuleSpec {
                name: "egress-ports".into(),
                source: "frontend".into(),
                destination: "0.0.0.0/0".parse().unwrap(),
                protocol: Protocol::Tcp,
                ports: excessive_ports,
            }],
        });
        assert_limit_error(&config, "ports_per_rule", MAX_PORTS_PER_RULE);
    }

    #[test]
    fn enabled_dns_reserves_stable_docker_service_addresses() {
        let mut ipv4 = config();
        ipv4.dns = Some(DnsSpec {
            enabled: true,
            domain: "test.vnet.internal".into(),
            forwarding: Vec::new(),
        });
        assert!(validate_config(&ipv4).is_ok());
        ipv4.subnets = vec![SubnetSpec {
            name: "frontend".into(),
            cidr: IpNet::from_str("192.0.2.0/24").unwrap(),
        }];
        ipv4.network.cidr = IpNet::from_str("192.0.0.0/16").unwrap();
        assert!(matches!(
            validate_config(&ipv4),
            Err(ValidationError::ReservedDockerDnsAddress {
                address: IpAddr::V4(DOCKER_DNS_IPV4),
                ..
            })
        ));

        let mut ipv6 = ipv6_config();
        ipv6.dns = Some(DnsSpec {
            enabled: true,
            domain: "test.vnet.internal".into(),
            forwarding: Vec::new(),
        });
        ipv6.subnets = vec![SubnetSpec {
            name: "frontend".into(),
            cidr: IpNet::from_str("2001:db8::/64").unwrap(),
        }];
        ipv6.network.cidr = IpNet::from_str("2001:db8::/32").unwrap();
        assert!(matches!(
            validate_config(&ipv6),
            Err(ValidationError::ReservedDockerDnsAddress {
                address: IpAddr::V6(DOCKER_DNS_IPV6),
                ..
            })
        ));
    }

    #[test]
    fn accepts_nested_non_overlapping_subnets() {
        assert!(validate_config(&config()).is_ok());
    }

    #[test]
    fn config_schema_version_defaults_for_existing_files_and_is_emitted() {
        let source = r#"
            [network]
            name = "production"
            cidr = "10.100.0.0/16"
        "#;
        let parsed: NetworkConfig = toml::from_str(source).unwrap();
        assert_eq!(parsed.network.name, "production");

        let serialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(serialized["schema_version"], CONFIG_SCHEMA_VERSION);
        assert_eq!(serialized["peering_policies"], serde_json::json!([]));
    }

    #[test]
    fn parses_optional_endpoint_policy_selectors_and_keeps_legacy_rules() {
        let source = r#"
            [network]
            name = "production"
            cidr = "10.100.0.0/16"

            [[subnets]]
            name = "frontend"
            cidr = "10.100.1.0/24"

            [[subnets]]
            name = "backend"
            cidr = "10.100.2.0/24"

            [[policies]]
            name = "frontend-to-backend"
            source = "frontend"
            destination = "backend"
            protocol = "tcp"
            ports = [443]
            action = "allow"

            [[policies]]
            name = "web-to-db"
            source = "frontend"
            destination = "backend"
            source_endpoint_id = "0123456789abcdef0123456789abcdef"
            destination_endpoint_id = "fedcba9876543210fedcba9876543210"
            protocol = "tcp"
            ports = [5432]
            action = "allow"
        "#;
        let parsed: NetworkConfig = toml::from_str(source).unwrap();
        assert_eq!(parsed.policies[0].source_endpoint_id, None);
        assert_eq!(parsed.policies[0].destination_endpoint_id, None);
        assert_eq!(
            parsed.policies[1].source_endpoint_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            parsed.policies[1].destination_endpoint_id.as_deref(),
            Some("fedcba9876543210fedcba9876543210")
        );
        let serialized = toml::to_string(&parsed).unwrap();
        assert_eq!(serialized.matches("source_endpoint_id =").count(), 1);
        assert_eq!(serialized.matches("destination_endpoint_id =").count(), 1);
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(
            serialized["policies"][0]
                .get("source_endpoint_id")
                .is_none()
        );
        assert_eq!(
            serialized["policies"][1]["source_endpoint_id"],
            "0123456789abcdef0123456789abcdef"
        );
        assert!(validate_config(&parsed).is_ok());
    }

    #[test]
    fn rejects_malformed_endpoint_policy_selector_ids() {
        let mut config = config();
        config.policies.push(PolicySpec {
            name: "web-to-db".into(),
            source: "frontend".into(),
            destination: "backend".into(),
            source_endpoint_id: Some("not-an-endpoint-id".into()),
            destination_endpoint_id: None,
            protocol: Protocol::Tcp,
            ports: vec![5432],
            action: PolicyAction::Allow,
        });
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidPolicyEndpointId { side: "source", .. })
        ));

        config.policies[0].source_endpoint_id = Some("0123456789ABCDEF0123456789ABCDEF".into());
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidPolicyEndpointId { side: "source", .. })
        ));
    }

    #[test]
    fn config_schema_version_accepts_current_and_rejects_unsupported_versions() {
        let current = r#"
            schema_version = 1
            [network]
            name = "production"
            cidr = "10.100.0.0/16"
        "#;
        assert!(toml::from_str::<NetworkConfig>(current).is_ok());

        let future = current.replace("schema_version = 1", "schema_version = 2");
        let error = toml::from_str::<NetworkConfig>(&future).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported network config schema_version 2")
        );
    }

    #[test]
    fn validates_dns_domain_labels() {
        let mut c = config();
        c.dns = Some(DnsSpec {
            enabled: true,
            domain: "production.vnet.internal".into(),
            forwarding: Vec::new(),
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

    fn forwarding_config(rules: &str) -> String {
        format!(
            r#"
            [network]
            name = "production"
            cidr = "10.100.0.0/16"
            [dns]
            enabled = true
            domain = "production.vnet.internal"
            {rules}
            "#
        )
    }

    #[test]
    fn legacy_dns_config_defaults_to_no_forwarding_rules() {
        let source = forwarding_config("");
        let parsed: NetworkConfig = toml::from_str(&source).unwrap();
        assert!(validate_config(&parsed).is_ok());
        assert_eq!(
            serde_json::to_value(parsed).unwrap()["dns"]["forwarding"],
            serde_json::json!([])
        );
    }

    #[test]
    fn dns_forwarding_validation_flag_defaults_false_and_round_trips() {
        let legacy: NetworkConfig = toml::from_str(&forwarding_config(
            "[[dns.forwarding]]\nzone = \"example.net\"\nupstreams = [\"192.0.2.53:53\"]",
        ))
        .unwrap();
        assert!(!legacy.dns.unwrap().forwarding[0].validate_dnssec);

        let enabled: NetworkConfig = toml::from_str(&forwarding_config(
            "[[dns.forwarding]]\nzone = \"example.net\"\nupstreams = [\"192.0.2.53:53\"]\nvalidate_dnssec = true",
        ))
        .unwrap();
        assert!(enabled.dns.as_ref().unwrap().forwarding[0].validate_dnssec);
        assert_eq!(
            serde_json::to_value(enabled).unwrap()["dns"]["forwarding"][0]["validate_dnssec"],
            true
        );
    }

    #[test]
    fn dns_forwarding_accepts_valid_dual_stack_upstreams() {
        let source = forwarding_config(
            r#"
            [[dns.forwarding]]
            zone = "example.net"
            upstreams = [
                "192.0.2.53:53", "192.0.2.54:53",
                "[2001:db8::53]:53", "[2001:db8::54]:53"
            ]
            "#,
        );
        let parsed: NetworkConfig = toml::from_str(&source).unwrap();
        assert!(validate_config(&parsed).is_ok());
    }

    #[test]
    fn dns_forwarding_rejects_duplicate_or_invalid_zones() {
        for rules in [
            r#"
            [[dns.forwarding]]
            zone = "example.net"
            upstreams = ["192.0.2.53:53"]
            [[dns.forwarding]]
            zone = "example.net"
            upstreams = ["192.0.2.54:53"]
            "#,
            r#"
            [[dns.forwarding]]
            zone = "Example.net"
            upstreams = ["192.0.2.53:53"]
            "#,
            r#"
            [[dns.forwarding]]
            zone = "bad..net"
            upstreams = ["192.0.2.53:53"]
            "#,
            r#"
            [[dns.forwarding]]
            zone = "example.net"
            upstreams = ["192.0.2.53:53"]
            [[dns.forwarding]]
            zone = "example.net."
            upstreams = ["192.0.2.54:53"]
            "#,
        ] {
            let source = forwarding_config(rules);
            let parsed: NetworkConfig = toml::from_str(&source).unwrap();
            assert!(validate_config(&parsed).is_err());
        }
    }

    #[test]
    fn dns_forwarding_requires_one_to_four_upstreams() {
        let empty = forwarding_config(
            r#"
            [[dns.forwarding]]
            zone = "example.net"
            upstreams = []
            "#,
        );
        let parsed: NetworkConfig = toml::from_str(&empty).unwrap();
        assert!(validate_config(&parsed).is_err());

        let too_many = forwarding_config(
            r#"
            [[dns.forwarding]]
            zone = "example.net"
            upstreams = [
                "192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53",
                "192.0.2.4:53", "192.0.2.5:53"
            ]
            "#,
        );
        let parsed: NetworkConfig = toml::from_str(&too_many).unwrap();
        assert!(validate_config(&parsed).is_err());
    }

    #[test]
    fn dns_forwarding_rejects_non_unicast_or_zero_port_upstreams() {
        for upstream in [
            "0.0.0.0:53",
            "127.0.0.1:53",
            "224.0.0.1:53",
            "255.255.255.255:53",
            "[::]:53",
            "[::1]:53",
            "[ff02::1]:53",
            "192.0.2.53:0",
        ] {
            let rules =
                format!("[[dns.forwarding]]\nzone = \"example.net\"\nupstreams = [\"{upstream}\"]");
            let source = forwarding_config(&rules);
            let parsed: NetworkConfig = toml::from_str(&source).unwrap();
            assert!(
                validate_config(&parsed).is_err(),
                "accepted invalid upstream {upstream}"
            );
        }
    }

    #[test]
    fn dns_forwarding_limits_rules_to_32() {
        let within_limit = (0..32)
            .map(|index| {
                format!(
                    "[[dns.forwarding]]\nzone = \"zone{index}.example\"\nupstreams = [\"192.0.2.53:53\"]"
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let source = forwarding_config(&within_limit);
        let parsed: NetworkConfig = toml::from_str(&source).unwrap();
        assert!(validate_config(&parsed).is_ok());

        let rules = (0..=32)
            .map(|index| {
                format!(
                    "[[dns.forwarding]]\nzone = \"zone{index}.example\"\nupstreams = [\"192.0.2.53:53\"]"
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let source = forwarding_config(&rules);
        let parsed: NetworkConfig = toml::from_str(&source).unwrap();
        assert!(matches!(
            validate_config(&parsed),
            Err(ValidationError::ResourceLimitExceeded {
                resource: "DNS forwarding rules",
                limit: 32
            })
        ));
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
            source_endpoint_id: None,
            destination_endpoint_id: None,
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

    fn peering_policy() -> PeeringPolicySpec {
        PeeringPolicySpec {
            name: "frontend-to-analytics".into(),
            source_network: "production".into(),
            source_subnet: "frontend".into(),
            source_endpoint_id: None,
            destination_network: "analytics".into(),
            destination_subnet: "database".into(),
            destination_endpoint_id: None,
            protocol: Protocol::Tcp,
            ports: vec![5432],
            action: PolicyAction::Allow,
        }
    }

    #[test]
    fn parses_optional_peering_endpoint_selectors_and_keeps_legacy_rules() {
        let source = r#"
            [network]
            name = "production"
            cidr = "10.100.0.0/16"

            [[subnets]]
            name = "frontend"
            cidr = "10.100.1.0/24"

            [[peering_policies]]
            name = "frontend-to-analytics"
            source_network = "production"
            source_subnet = "frontend"
            destination_network = "analytics"
            destination_subnet = "database"
            protocol = "tcp"
            ports = [5432]
            action = "allow"

            [[peering_policies]]
            name = "web-to-db"
            source_network = "production"
            source_subnet = "frontend"
            source_endpoint_id = "0123456789abcdef0123456789abcdef"
            destination_network = "analytics"
            destination_subnet = "database"
            destination_endpoint_id = "fedcba9876543210fedcba9876543210"
            protocol = "tcp"
            ports = [5432]
            action = "allow"
        "#;
        let parsed: NetworkConfig = toml::from_str(source).unwrap();
        assert_eq!(parsed.peering_policies[0].source_endpoint_id, None);
        assert_eq!(parsed.peering_policies[0].destination_endpoint_id, None);
        assert_eq!(
            parsed.peering_policies[1].source_endpoint_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            parsed.peering_policies[1]
                .destination_endpoint_id
                .as_deref(),
            Some("fedcba9876543210fedcba9876543210")
        );
        let serialized = toml::to_string(&parsed).unwrap();
        assert_eq!(serialized.matches("source_endpoint_id =").count(), 1);
        assert_eq!(serialized.matches("destination_endpoint_id =").count(), 1);
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(
            serialized["peering_policies"][0]
                .get("source_endpoint_id")
                .is_none()
        );
        assert_eq!(
            serialized["peering_policies"][1]["destination_endpoint_id"],
            "fedcba9876543210fedcba9876543210"
        );
        assert!(validate_config(&parsed).is_ok());
    }

    #[test]
    fn rejects_malformed_peering_endpoint_selector_ids() {
        let mut config = config();
        let mut policy = peering_policy();
        policy.source_endpoint_id = Some("not-an-endpoint-id".into());
        config.peering_policies = vec![policy];
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidPeeringPolicyEndpointId { side: "source", .. })
        ));

        let mut policy = peering_policy();
        policy.destination_endpoint_id = Some("0123456789ABCDEF0123456789ABCDEF".into());
        config.peering_policies = vec![policy];
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidPeeringPolicyEndpointId {
                side: "destination",
                ..
            })
        ));
    }

    #[test]
    fn validates_direct_peering_policy_with_one_local_network() {
        let mut c = config();
        c.peering_policies = vec![peering_policy()];
        assert!(validate_config(&c).is_ok());

        let mut reversed = peering_policy();
        reversed.source_network = "analytics".into();
        reversed.source_subnet = "database".into();
        reversed.destination_network = "production".into();
        reversed.destination_subnet = "frontend".into();
        c.peering_policies = vec![reversed];
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn rejects_invalid_peering_policy_networks_and_local_subnets() {
        let mut c = config();
        let mut policy = peering_policy();
        policy.source_network = "analytics".into();
        assert!(matches!(
            validate_config(&NetworkConfig {
                peering_policies: vec![policy],
                ..c.clone()
            }),
            Err(ValidationError::InvalidPeeringPolicyNetworks(_))
        ));

        let mut policy = peering_policy();
        policy.destination_network = "production".into();
        assert!(matches!(
            validate_config(&NetworkConfig {
                peering_policies: vec![policy],
                ..c.clone()
            }),
            Err(ValidationError::InvalidPeeringPolicyNetworks(_))
        ));

        let mut policy = peering_policy();
        policy.source_subnet = "missing".into();
        c.peering_policies = vec![policy];
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::UnknownSubnet(name)) if name == "missing"
        ));
    }

    #[test]
    fn rejects_invalid_peering_policy_protocol_ports_names_and_duplicates() {
        let mut c = config();
        let mut policy = peering_policy();
        policy.name = "Invalid_Name".into();
        c.peering_policies = vec![policy];
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidName(_))
        ));

        let mut policy = peering_policy();
        policy.ports.clear();
        c.peering_policies = vec![policy];
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::EmptyPorts(_))
        ));

        let mut policy = peering_policy();
        policy.ports = vec![0];
        c.peering_policies = vec![policy];
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidPort(_))
        ));

        let mut policy = peering_policy();
        policy.protocol = Protocol::Icmp;
        policy.ports.clear();
        c.peering_policies = vec![policy.clone()];
        assert!(validate_config(&c).is_ok());
        policy.name = "another-rule".into();
        policy.ports = vec![7];
        c.peering_policies = vec![policy];
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidPort(_))
        ));

        let policy = peering_policy();
        c.peering_policies = vec![policy.clone(), policy];
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::DuplicatePeeringPolicy(_))
        ));
    }

    fn ingress_rule(address: &str, protocol: &str) -> serde_json::Value {
        serde_json::json!({
            "endpoint": "web",
            "external_address": address,
            "protocol": protocol,
            "external_port": 443,
            "target_port": 3000
        })
    }

    fn ingress_config(mut config: NetworkConfig, rules: Vec<serde_json::Value>) -> NetworkConfig {
        config.gateway = Some(
            serde_json::from_value(serde_json::json!({
                "enabled": true,
                "node_identity": "gateway-a",
                "uplink_interface": "eth0",
                "ingress": rules
            }))
            .unwrap(),
        );
        config
    }

    #[test]
    fn accepts_explicit_tcp_and_udp_ingress_without_egress_or_nat() {
        for (config, address) in [(config(), "192.0.2.42"), (ipv6_config(), "2001:db8::42")] {
            let config = ingress_config(
                config,
                vec![ingress_rule(address, "tcp"), ingress_rule(address, "udp")],
            );
            validate_config(&config).unwrap();
            let encoded = serde_json::to_value(config).unwrap();
            assert_eq!(
                encoded["gateway"]["ingress"],
                serde_json::json!([ingress_rule(address, "tcp"), ingress_rule(address, "udp")])
            );
        }
    }

    #[test]
    fn ingress_requires_a_valid_gateway_node_identity() {
        let mut config = ingress_config(config(), vec![ingress_rule("192.0.2.42", "tcp")]);
        config.gateway.as_mut().unwrap().node_identity = None;
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidGateway(message)) if message.contains("node identity")
        ));

        config.gateway.as_mut().unwrap().node_identity = Some("".into());
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidGateway(message)) if message.contains("node identity")
        ));
    }

    #[test]
    fn rejects_ipv6_ingress_address_on_ipv4_network() {
        let config = ingress_config(config(), vec![ingress_rule("2001:db8::42", "tcp")]);
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidGateway(message)) if message.contains("address family")
        ));
    }

    #[test]
    fn rejects_ipv4_ingress_address_on_ipv6_network() {
        let config = ingress_config(ipv6_config(), vec![ingress_rule("192.0.2.42", "tcp")]);
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidGateway(message)) if message.contains("address family")
        ));
    }

    #[test]
    fn schema_v1_gateway_can_omit_ingress() {
        let parsed: NetworkConfig =
            toml::from_str(include_str!("../../../examples/egress-nat.toml")).unwrap();
        validate_config(&parsed).unwrap();
        assert!(
            serde_json::to_value(parsed).unwrap()["gateway"]
                .get("ingress")
                .is_none()
        );
    }

    #[test]
    fn rejects_duplicate_ingress_tuple_even_when_target_differs() {
        let first = ingress_rule("192.0.2.42", "tcp");
        let mut second = first.clone();
        second["endpoint"] = "other-web".into();
        second["target_port"] = 3001.into();
        assert!(validate_config(&ingress_config(config(), vec![first, second])).is_err());
    }

    #[test]
    fn rejects_invalid_ingress_addresses_protocols_names_and_ports() {
        for (field, invalid) in [
            ("external_address", "0.0.0.0".into()),
            ("external_address", "127.0.0.1".into()),
            ("external_address", "224.0.0.1".into()),
            ("external_address", "255.255.255.255".into()),
            ("external_address", "::".into()),
            ("external_address", "::1".into()),
            ("external_address", "ff02::1".into()),
            ("external_address", "::ffff:192.0.2.42".into()),
            ("protocol", "icmp".into()),
            ("protocol", "any".into()),
            ("endpoint", "Invalid_Name".into()),
            ("external_port", 0.into()),
            ("target_port", 0.into()),
        ] {
            let mut rule = ingress_rule("192.0.2.42", "tcp");
            rule[field] = invalid;
            let network = if rule["external_address"]
                .as_str()
                .is_some_and(|address| address.contains(':'))
            {
                ipv6_config()
            } else {
                config()
            };
            assert!(
                validate_config(&ingress_config(network, vec![rule.clone()])).is_err(),
                "accepted invalid {field} in {rule}"
            );
        }
    }

    #[test]
    fn rejects_ingress_without_an_enabled_gateway_and_uplink() {
        let mut config = ingress_config(config(), vec![ingress_rule("192.0.2.42", "udp")]);
        config.gateway.as_mut().unwrap().uplink_interface = None;
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidGateway(_))
        ));
        config.gateway.as_mut().unwrap().enabled = false;
        assert!(matches!(
            validate_config(&config),
            Err(ValidationError::InvalidGateway(_))
        ));
    }

    fn valid_gateway() -> GatewaySpec {
        GatewaySpec {
            enabled: true,
            node_identity: None,
            nat: true,
            uplink_interface: Some("eth0".into()),
            ingress: vec![],
            egress: vec![EgressRuleSpec {
                name: "web-egress".into(),
                source: "frontend".into(),
                destination: IpNet::from_str("0.0.0.0/0").unwrap(),
                protocol: Protocol::Tcp,
                ports: vec![443],
            }],
        }
    }

    #[test]
    fn accepts_explicit_ipv4_gateway_egress() {
        let mut c = config();
        c.gateway = Some(valid_gateway());
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn disabled_gateway_rejects_latent_settings() {
        let mut c = config();
        let mut gateway = valid_gateway();
        gateway.enabled = false;
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidGateway(_))
        ));
    }

    #[test]
    fn enabled_gateway_requires_an_explicit_rule_and_uplink() {
        let mut c = config();
        let mut gateway = valid_gateway();
        gateway.egress.clear();
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidGateway(_))
        ));

        let mut gateway = valid_gateway();
        gateway.uplink_interface = None;
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidGateway(_))
        ));
    }

    #[test]
    fn gateway_egress_requires_known_source_and_matching_address_family() {
        let mut c = config();
        let mut gateway = valid_gateway();
        gateway.egress[0].source = "missing".into();
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::UnknownSubnet(_))
        ));

        let mut gateway = valid_gateway();
        gateway.egress[0].destination = IpNet::from_str("2001:db8::/32").unwrap();
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidGateway(_))
        ));

        let mut gateway = valid_gateway();
        gateway.egress[0].destination = IpNet::from_str("2001:db8::/32").unwrap();
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidGateway(_))
        ));
    }

    #[test]
    fn accepts_ipv6_gateway_egress_without_nat() {
        let mut c = ipv6_config();
        c.gateway = Some(GatewaySpec {
            enabled: true,
            node_identity: None,
            nat: false,
            uplink_interface: Some("eth0".into()),
            ingress: vec![],
            egress: vec![EgressRuleSpec {
                name: "web-egress".into(),
                source: "frontend".into(),
                destination: IpNet::from_str("2001:db8::/32").unwrap(),
                protocol: Protocol::Tcp,
                ports: vec![443],
            }],
        });
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn ipv4_gateway_egress_requires_nat() {
        let mut c = config();
        let mut gateway = valid_gateway();
        gateway.nat = false;
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidGateway(_))
        ));
        c.gateway.as_mut().unwrap().nat = true;
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn gateway_egress_validates_names_uniqueness_ports_protocol_and_uplink() {
        let mut c = config();
        let mut gateway = valid_gateway();
        gateway.egress.push(gateway.egress[0].clone());
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::DuplicateEgressRule(_))
        ));

        let mut gateway = valid_gateway();
        gateway.egress[0].name = "Bad_Name".into();
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidName(_))
        ));

        let mut gateway = valid_gateway();
        gateway.egress[0].ports = vec![0];
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidPort(_))
        ));

        let mut gateway = valid_gateway();
        gateway.egress[0].protocol = Protocol::Icmp;
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidPort(_))
        ));

        let mut gateway = valid_gateway();
        gateway.uplink_interface = Some("interface-name-too-long".into());
        c.gateway = Some(gateway);
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidGateway(_))
        ));
    }

    #[test]
    fn legacy_enabled_gateway_defaults_fail_closed() {
        let mut c = config();
        // Serde defaults for fields absent from old stored configs are
        // false/None/empty; enabled legacy configurations lack explicit rules.
        c.gateway = Some(GatewaySpec {
            enabled: true,
            node_identity: None,
            nat: true,
            uplink_interface: None,
            ingress: vec![],
            egress: vec![],
        });
        assert!(matches!(
            validate_config(&c),
            Err(ValidationError::InvalidGateway(_))
        ));
    }

    #[test]
    fn rejects_uppercase_or_unsafe_names() {
        assert!(validate_name("Bad_Name").is_err());
        assert!(validate_name("-bad").is_err());
        assert!(validate_name("ok-1").is_ok());
    }

    #[test]
    fn endpoint_attachment_defaults_to_namespace_for_legacy_json() {
        let endpoint: Endpoint = serde_json::from_str(
            r#"{"id":"endpoint-a","network":"blue","subnet":"apps","name":"web","address":"10.0.0.2"}"#,
        )
        .unwrap();
        assert_eq!(endpoint.attachment, EndpointAttachment::Namespace);
        assert_eq!(
            serde_json::to_value(&endpoint).unwrap()["attachment"],
            "namespace"
        );
    }
}
