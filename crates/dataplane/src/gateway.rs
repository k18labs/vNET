use crate::DataplaneError;
use ipnet::IpNet;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use vnet_core::{Endpoint, EndpointAttachment, NetworkConfig, Protocol};

#[derive(Clone, Debug)]
pub(super) struct GatewayPlan {
    uplink: String,
    marker: String,
    rules: Vec<GatewayRule>,
    ingress: Vec<IngressRule>,
    ipv4: bool,
    ipv6: bool,
}

#[derive(Clone, Debug)]
struct IngressRule {
    external: SocketAddr,
    target_port: u16,
    transport: &'static str,
    endpoint: Option<Endpoint>,
}

impl IngressRule {
    fn comment(&self, endpoint: &Endpoint) -> String {
        let id = vnet_core::dataplane_hash(&[
            self.transport,
            &self.external.to_string(),
            &self.target_port.to_string(),
            &endpoint.address.to_string(),
            &endpoint.id,
        ]);
        format!("gateway:ingress:{id:016x}")
    }
}

#[derive(Clone, Debug)]
struct GatewayRule {
    name: String,
    source: String,
    destination: IpNet,
    protocol: Protocol,
    ports: Vec<u16>,
}

impl GatewayPlan {
    pub(super) fn uplink(&self) -> &str {
        &self.uplink
    }

    fn endpoint_authorized_family(&self, endpoint: &Endpoint, ipv4: bool) -> bool {
        endpoint.address.is_ipv4() == ipv4
            && (self.rules.iter().any(|rule| {
                rule.source == endpoint.subnet && matches!(rule.destination, IpNet::V4(_)) == ipv4
            }) || self.ingress.iter().any(|rule| {
                rule.endpoint
                    .as_ref()
                    .is_some_and(|target| target.id == endpoint.id)
            }))
    }
}

pub(super) fn build(
    config: &NetworkConfig,
    endpoints: &[Endpoint],
) -> Result<Option<GatewayPlan>, DataplaneError> {
    let Some(gateway) = config.gateway.as_ref().filter(|gateway| gateway.enabled) else {
        return Ok(None);
    };
    let uplink = gateway
        .uplink_interface
        .clone()
        .ok_or_else(|| DataplaneError::InvalidEndpoint("gateway uplink is missing".into()))?;
    let rules = gateway
        .egress
        .iter()
        .map(|rule| GatewayRule {
            name: rule.name.clone(),
            source: rule.source.clone(),
            destination: rule.destination,
            protocol: rule.protocol,
            ports: rule.ports.clone(),
        })
        .collect::<Vec<_>>();
    let ipv4 = rules
        .iter()
        .any(|rule| matches!(rule.destination, IpNet::V4(_)));
    let ipv6 = rules
        .iter()
        .any(|rule| matches!(rule.destination, IpNet::V6(_)));
    if ipv4 && !gateway.nat {
        return Err(DataplaneError::InvalidEndpoint(
            "IPv4 gateway egress requires NAT to be explicitly enabled".into(),
        ));
    }
    let mut ingress = Vec::new();
    for rule in &gateway.ingress {
        let endpoint = endpoints
            .iter()
            .find(|e| e.network == config.network.name && e.name == rule.endpoint);
        let external_v4 = rule.external_address.is_ipv4();
        if external_v4 != matches!(config.network.cidr, IpNet::V4(_))
            || endpoint.is_some_and(|e| e.address.is_ipv4() != external_v4)
        {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "ingress address {} and target {} must match the network address family",
                rule.external_address, rule.endpoint
            )));
        }
        let transport = match rule.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            _ => {
                return Err(DataplaneError::InvalidEndpoint(
                    "ingress requires TCP or UDP".into(),
                ));
            }
        };
        ingress.push(IngressRule {
            external: SocketAddr::new(rule.external_address, rule.external_port),
            target_port: rule.target_port,
            transport,
            endpoint: endpoint.cloned(),
        });
    }
    let encoded = serde_json::to_string(gateway)
        .map_err(|error| gateway_error(format!("cannot encode desired state: {error}")))?;
    let marker = format!(
        "gateway-state:{:016x}",
        vnet_core::dataplane_hash(&[&config.network.name, &encoded])
    );
    Ok(Some(GatewayPlan {
        uplink,
        marker,
        rules,
        ipv4: ipv4 || ingress.iter().any(|rule| rule.external.is_ipv4()),
        ipv6: ipv6 || ingress.iter().any(|rule| rule.external.is_ipv6()),
        ingress,
    }))
}

fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn protocol_selectors(
    protocol: Protocol,
    ipv4: bool,
) -> (Option<&'static str>, Option<&'static str>) {
    match protocol {
        Protocol::Tcp => (Some("tcp"), Some("tcp")),
        Protocol::Udp => (Some("udp"), Some("udp")),
        Protocol::Icmp if ipv4 => (Some("ip protocol icmp"), Some("icmp")),
        Protocol::Icmp => (Some("meta l4proto ipv6-icmp"), Some("ipv6-icmp")),
        Protocol::Any => (None, None),
    }
}

fn append_ports(selector: &mut String, keyword: &str, ports: &[u16]) {
    if !ports.is_empty() {
        selector.push_str(&format!(
            " {keyword} {{ {} }}",
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}

pub(super) fn append_nft(
    script: &mut String,
    plan: &GatewayPlan,
    endpoints: &[Endpoint],
    router_interface: impl Fn(&Endpoint) -> String,
) {
    script.push_str("add chain inet vnet postrouting { type nat hook postrouting priority srcnat; policy accept; }\n");
    script.push_str(&format!(
        "add rule inet vnet postrouting counter comment {}\n",
        quote(&plan.marker)
    ));
    let uplink = quote(&plan.uplink);
    if !plan.ingress.is_empty() {
        script.push_str("add chain inet vnet prerouting { type nat hook prerouting priority dstnat; policy accept; }\n");
    }
    for rule in &plan.ingress {
        let Some(endpoint) = &rule.endpoint else {
            continue;
        };
        let interface = quote(&router_interface(endpoint));
        let family = if rule.external.is_ipv4() { "ip" } else { "ip6" };
        let transport = rule.transport;
        let external = rule.external.ip();
        let port = rule.external.port();
        let target = endpoint.address;
        let target_port = rule.target_port;
        let translated = SocketAddr::new(target, target_port);
        let id = rule.comment(endpoint);
        script.push_str(&format!(
            "add rule inet vnet prerouting iifname {uplink} {family} daddr {external} {transport} dport {port} dnat {family} to {translated} comment \"{id}:dnat\"\n"
        ));
        // Test both conntrack tuples on every forwarded packet. Updating the
        // target or its port must also withdraw previously translated flows.
        // DNAT state binds replies to the published mapping, and the forward
        // rule below enforces the translated target port. Match the reply
        // address without `ct reply proto-src`, which nftables 1.0.6 rejects.
        let connection = format!(
            "ct status dnat ct original {family} daddr {external} ct original protocol {transport} ct reply {family} saddr {target}"
        );
        script.push_str(&format!(
            "add rule inet vnet forward iifname {uplink} oifname {interface} ct direction original ct state {{ new, established }} {connection} {family} daddr {target} {transport} dport {target_port} accept comment \"{id}:forward\"\n"
        ));
        script.push_str(&format!(
            "add rule inet vnet forward iifname {interface} oifname {uplink} ct direction reply ct state established {connection} {transport} sport {target_port} accept comment \"{id}:reply\"\n"
        ));
        script.push_str(&format!(
            "add rule inet vnet forward iifname {interface} oifname {uplink} ct direction reply ct state related {connection} accept comment \"{id}:related\"\n"
        ));
    }
    for rule in &plan.rules {
        let ipv4 = matches!(rule.destination, IpNet::V4(_));
        let family = if ipv4 { "ip" } else { "ip6" };
        let (protocol_match, protocol_ct) = protocol_selectors(rule.protocol, ipv4);
        for endpoint in endpoints
            .iter()
            .filter(|endpoint| endpoint.subnet == rule.source && endpoint.address.is_ipv4() == ipv4)
        {
            let router_interface = quote(&router_interface(endpoint));
            let comment = quote(&format!("gateway:{}:{}", rule.name, endpoint.id));
            let base = format!(
                "{family} saddr {} {family} daddr {}",
                endpoint.address, rule.destination
            );
            let mut outbound =
                format!("iifname {router_interface} oifname {uplink} ct state new {base}");
            if let Some(protocol_match) = protocol_match {
                outbound.push_str(&format!(" {protocol_match}"));
            }
            append_ports(&mut outbound, "dport", &rule.ports);
            script.push_str(&format!(
                "add rule inet vnet forward {outbound} accept comment {comment}\n"
            ));

            let mut established = format!(
                "ct state established ct direction original iifname {router_interface} oifname {uplink} ct original {family} saddr {} ct original {family} daddr {}",
                endpoint.address, rule.destination
            );
            if let Some(protocol_ct) = protocol_ct {
                established.push_str(&format!(" ct original protocol {protocol_ct}"));
            }
            if let Some(protocol_match) = protocol_match {
                established.push_str(&format!(" {protocol_match}"));
            }
            append_ports(&mut established, "dport", &rule.ports);
            script.push_str(&format!(
                "add rule inet vnet forward {established} accept comment {}\n",
                quote(&format!(
                    "gateway:{}:{}:established",
                    rule.name, endpoint.id
                ))
            ));

            for (state, suffix) in [("established", "reply"), ("related", "related")] {
                let mut reply = format!(
                    "ct state {state} ct direction reply iifname {uplink} oifname {router_interface} ct original {family} saddr {} ct original {family} daddr {}",
                    endpoint.address, rule.destination
                );
                if let Some(protocol_ct) = protocol_ct {
                    reply.push_str(&format!(" ct original protocol {protocol_ct}"));
                }
                if state == "established" {
                    if let Some(protocol_match) = protocol_match {
                        reply.push_str(&format!(" {protocol_match}"));
                    }
                    append_ports(&mut reply, "sport", &rule.ports);
                }
                script.push_str(&format!(
                    "add rule inet vnet forward {reply} accept comment {}\n",
                    quote(&format!("gateway:{}:{}:{suffix}", rule.name, endpoint.id))
                ));
            }

            if ipv4 {
                let mut nat = format!("oifname {uplink} {base}");
                if let Some(protocol_match) = protocol_match {
                    nat.push_str(&format!(" {protocol_match}"));
                }
                append_ports(&mut nat, "dport", &rule.ports);
                script.push_str(&format!(
                    "add rule inet vnet postrouting {nat} masquerade comment {}\n",
                    quote(&format!("gateway:{}:{}:nat", rule.name, endpoint.id))
                ));
            }
        }
    }
    // Internal subnet rules follow these drops. They authorize traffic inside
    // the network even when an external interface sees overlapping addresses.
    script.push_str(&format!(
        "add rule inet vnet forward iifname {uplink} drop comment \"gateway:drop-in\"\n"
    ));
    script.push_str(&format!(
        "add rule inet vnet forward oifname {uplink} drop comment \"gateway:drop-out\"\n"
    ));
}

#[derive(Deserialize)]
struct LinkInventory {
    ifname: String,
    #[serde(default)]
    ifalias: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    linkinfo: Option<LinkInfo>,
}

#[derive(Deserialize)]
struct LinkInfo {
    info_kind: String,
}

#[derive(Deserialize)]
struct AddressInventory {
    ifname: String,
    #[serde(default)]
    addr_info: Vec<AddressInfo>,
}

#[derive(Deserialize)]
struct AddressInfo {
    family: String,
    local: String,
    #[serde(default)]
    tentative: bool,
    #[serde(default)]
    dadfailed: bool,
}

#[derive(Deserialize)]
struct RouteInventory {
    #[serde(default)]
    dst: Option<String>,
    #[serde(default)]
    dev: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    prefsrc: Option<String>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
}

fn gateway_error(message: impl Into<String>) -> DataplaneError {
    DataplaneError::InvalidEndpoint(format!("gateway uplink: {}", message.into()))
}

struct UplinkInventory<'a> {
    links: &'a [u8],
    addresses_v4: &'a [u8],
    routes_v4: &'a [u8],
    addresses_v6: &'a [u8],
    routes_v6: &'a [u8],
}

#[derive(Clone, Copy)]
struct RequiredFamilies<'a> {
    ipv4: bool,
    ipv6: bool,
    ingress: &'a [IngressRule],
}

fn attest_inventory(
    network: &str,
    uplink: &str,
    inventory: UplinkInventory<'_>,
    required: RequiredFamilies<'_>,
) -> Result<(), DataplaneError> {
    let links: Vec<LinkInventory> = serde_json::from_slice(inventory.links)
        .map_err(|error| gateway_error(error.to_string()))?;
    let link = links
        .iter()
        .find(|link| link.ifname == uplink)
        .ok_or_else(|| gateway_error(format!("{uplink} is missing")))?;
    let expected_alias = format!("vnet-gateway:{network}");
    if link.ifalias.as_deref() != Some(expected_alias.as_str()) {
        return Err(gateway_error(format!(
            "{uplink} must have alias {expected_alias}"
        )));
    }
    if !link.flags.iter().any(|flag| flag == "UP") {
        return Err(gateway_error(format!("{uplink} is down")));
    }
    let kind = link.linkinfo.as_ref().map(|info| info.info_kind.as_str());
    if !matches!(kind, Some("veth" | "macvlan" | "ipvlan")) {
        return Err(gateway_error(format!(
            "{uplink} must be a veth, macvlan, or ipvlan"
        )));
    }

    for (ipv4, needed, family, label, addresses, routes) in [
        (
            true,
            required.ipv4,
            "inet",
            "IPv4",
            inventory.addresses_v4,
            inventory.routes_v4,
        ),
        (
            false,
            required.ipv6,
            "inet6",
            "IPv6",
            inventory.addresses_v6,
            inventory.routes_v6,
        ),
    ] {
        if !needed {
            continue;
        }
        let addresses: Vec<AddressInventory> =
            serde_json::from_slice(addresses).map_err(|error| gateway_error(error.to_string()))?;
        let usable: std::collections::HashSet<_> = addresses
            .iter()
            .filter(|entry| entry.ifname == uplink)
            .flat_map(|entry| &entry.addr_info)
            .filter(|address| address.family == family && !address.tentative && !address.dadfailed)
            .filter_map(|address| address.local.parse::<IpAddr>().ok())
            .filter(|address| {
                address.is_ipv4() == ipv4
                    && !address.is_unspecified()
                    && !address.is_multicast()
                    && !address.is_loopback()
                    && !matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local())
            })
            .collect();
        if usable.is_empty() {
            return Err(gateway_error(format!(
                "{uplink} has no usable {label} address"
            )));
        }
        for exposure in required
            .ingress
            .iter()
            .filter(|rule| rule.external.is_ipv4() == ipv4)
        {
            if !usable.contains(&exposure.external.ip()) {
                return Err(gateway_error(format!(
                    "{} is not a usable address on {uplink}",
                    exposure.external.ip()
                )));
            }
        }
        let routes: Vec<RouteInventory> =
            serde_json::from_slice(routes).map_err(|error| gateway_error(error.to_string()))?;
        if !routes.iter().any(|route| {
            route.dst.as_deref() == Some("default")
                && route.dev.as_deref().is_none_or(|device| device == uplink)
                && matches!(route.kind.as_deref(), None | Some("unicast"))
        }) {
            return Err(gateway_error(format!(
                "{uplink} has no unicast {label} default route"
            )));
        }
    }
    Ok(())
}

pub(super) fn attest(
    router: &str,
    network: &str,
    plan: &GatewayPlan,
) -> Result<(), DataplaneError> {
    let link = super::checked(
        "ip",
        &[
            "-j",
            "-d",
            "-n",
            router,
            "link",
            "show",
            "dev",
            plan.uplink(),
        ],
    )?;
    let (addresses_v4, routes_v4) = if plan.ipv4 {
        let address = super::checked(
            "ip",
            &[
                "-j",
                "-4",
                "-n",
                router,
                "addr",
                "show",
                "dev",
                plan.uplink(),
            ],
        )?;
        let route = super::checked(
            "ip",
            &[
                "-j",
                "-4",
                "-n",
                router,
                "route",
                "show",
                "default",
                "dev",
                plan.uplink(),
            ],
        )?;
        (address.stdout, route.stdout)
    } else {
        (b"[]".to_vec(), b"[]".to_vec())
    };
    let (addresses_v6, routes_v6) = if plan.ipv6 {
        let address = super::checked(
            "ip",
            &[
                "-j",
                "-6",
                "-n",
                router,
                "addr",
                "show",
                "dev",
                plan.uplink(),
            ],
        )?;
        let route = super::checked(
            "ip",
            &[
                "-j",
                "-6",
                "-n",
                router,
                "route",
                "show",
                "default",
                "dev",
                plan.uplink(),
            ],
        )?;
        (address.stdout, route.stdout)
    } else {
        (b"[]".to_vec(), b"[]".to_vec())
    };
    attest_inventory(
        network,
        plan.uplink(),
        UplinkInventory {
            links: &link.stdout,
            addresses_v4: &addresses_v4,
            routes_v4: &routes_v4,
            addresses_v6: &addresses_v6,
            routes_v6: &routes_v6,
        },
        RequiredFamilies {
            ipv4: plan.ipv4,
            ipv6: plan.ipv6,
            ingress: &plan.ingress,
        },
    )
}

pub(super) fn reconcile_endpoint_routes(
    plan: Option<&GatewayPlan>,
    endpoints: &[Endpoint],
) -> Result<(), DataplaneError> {
    for endpoint in endpoints
        .iter()
        .filter(|endpoint| endpoint.attachment == EndpointAttachment::Namespace)
    {
        let namespace = super::endpoint_name(endpoint);
        let (router, _, _) = super::transit_pair(endpoint)?;
        for (ipv4, family) in [(true, "-4"), (false, "-6")] {
            if plan.is_some_and(|plan| plan.endpoint_authorized_family(endpoint, ipv4)) {
                super::checked(
                    "ip",
                    &[
                        "-n",
                        &namespace,
                        family,
                        "route",
                        "replace",
                        "default",
                        "via",
                        &router.to_string(),
                        "dev",
                        "eth0",
                        "src",
                        &endpoint.address.to_string(),
                    ],
                )?;
            } else {
                super::checked(
                    "ip",
                    &["-n", &namespace, family, "route", "flush", "default"],
                )?;
            }
        }
    }
    Ok(())
}

fn endpoint_route_ready(
    endpoint: &Endpoint,
    ipv4: bool,
    expected: bool,
) -> Result<bool, DataplaneError> {
    let namespace = super::endpoint_name(endpoint);
    let family = if ipv4 { "-4" } else { "-6" };
    let output = super::checked(
        "ip",
        &["-j", family, "-n", &namespace, "route", "show", "default"],
    )?;
    let (gateway, _, _) = super::transit_pair(endpoint)?;
    endpoint_routes_ready(endpoint, &gateway.to_string(), expected, &output.stdout)
}

fn endpoint_routes_ready(
    endpoint: &Endpoint,
    gateway: &str,
    expected: bool,
    inventory: &[u8],
) -> Result<bool, DataplaneError> {
    let routes: Vec<RouteInventory> = serde_json::from_slice(inventory)
        .map_err(|error| gateway_error(format!("cannot inspect endpoint route: {error}")))?;
    if !expected {
        return Ok(routes.is_empty());
    }
    if routes.len() != 1 {
        return Ok(false);
    }
    let source = endpoint.address.to_string();
    let route = &routes[0];
    Ok(route.dst.as_deref() == Some("default")
        && route.dev.as_deref() == Some("eth0")
        && route.gateway.as_deref() == Some(gateway)
        && route.prefsrc.as_deref() == Some(source.as_str()))
}

fn endpoint_defaults_ready(
    endpoints: &[Endpoint],
    mut inspect: impl FnMut(&Endpoint, bool) -> Result<bool, DataplaneError>,
) -> Result<bool, DataplaneError> {
    for endpoint in endpoints
        .iter()
        .filter(|endpoint| endpoint.attachment == EndpointAttachment::Namespace)
    {
        for ipv4 in [true, false] {
            if !inspect(endpoint, ipv4)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

// Compare rule positions within each chain, including rules with no comment.
// A rule inserted ahead of the gateway drops changes which traffic can pass.
fn rule_inventory_ready(script: &str, inventory: &serde_json::Value) -> bool {
    use std::collections::BTreeMap;

    let mut expected = BTreeMap::<&str, Vec<String>>::new();
    for rule in script
        .lines()
        .filter_map(|line| line.strip_prefix("add rule inet vnet "))
    {
        let Some((chain, rule)) = rule.split_once(' ') else {
            return false;
        };
        let Some((_, comment)) = rule.rsplit_once(" comment ") else {
            return false;
        };
        let Ok(comment) = serde_json::from_str::<String>(comment) else {
            return false;
        };
        expected.entry(chain).or_default().push(comment);
    }
    let Some(rows) = inventory["nftables"].as_array() else {
        return false;
    };
    let mut actual = BTreeMap::<&str, Vec<String>>::new();
    for row in rows.iter().filter_map(|row| row.get("rule")) {
        if super::capture::observer(row).is_some() {
            continue;
        }
        let (Some(chain), Some(comment)) = (row["chain"].as_str(), row["comment"].as_str()) else {
            return false;
        };
        actual.entry(chain).or_default().push(comment.to_owned());
    }
    actual == expected
}

pub(super) fn ready(
    router: &str,
    config: &NetworkConfig,
    plan: Option<&GatewayPlan>,
    endpoints: &[Endpoint],
) -> Result<bool, DataplaneError> {
    if let Some(plan) = plan
        && (plan.ingress.iter().any(|rule| rule.endpoint.is_none())
            || attest(router, &config.network.name, plan).is_err())
    {
        return Ok(false);
    }
    if !endpoint_defaults_ready(endpoints, |endpoint, ipv4| {
        endpoint_route_ready(
            endpoint,
            ipv4,
            plan.is_some_and(|plan| plan.endpoint_authorized_family(endpoint, ipv4)),
        )
    })? {
        return Ok(false);
    }
    let Some(plan) = plan else {
        return Ok(true);
    };
    let output = super::checked(
        "ip",
        &[
            "netns", "exec", router, "nft", "-j", "list", "table", "inet", "vnet",
        ],
    )?;
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| gateway_error(format!("cannot inspect firewall: {error}")))?;
    let script = super::firewall_script(config, endpoints, Some(plan), &[])?;
    Ok(rule_inventory_ready(&script, &value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use std::{net::IpAddr, str::FromStr};
    use vnet_core::{
        EgressRuleSpec, Endpoint, GatewaySpec, NetworkConfig, NetworkSpec, Protocol, SubnetSpec,
    };

    #[cfg(target_os = "linux")]
    #[path = "gateway_ingress_acceptance.rs"]
    mod ingress_acceptance;

    fn fixture() -> (NetworkConfig, Vec<Endpoint>) {
        let config = NetworkConfig {
            network: NetworkSpec {
                name: "egress-test".into(),
                cidr: IpNet::from_str("10.42.0.0/16").unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![
                SubnetSpec {
                    name: "allowed".into(),
                    cidr: IpNet::from_str("10.42.1.0/24").unwrap(),
                },
                SubnetSpec {
                    name: "blocked".into(),
                    cidr: IpNet::from_str("10.42.2.0/24").unwrap(),
                },
            ],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: Some(GatewaySpec {
                enabled: true,
                node_identity: None,
                nat: true,
                uplink_interface: Some("uplink0".into()),
                ingress: vec![],
                egress: vec![EgressRuleSpec {
                    name: "https-out".into(),
                    source: "allowed".into(),
                    destination: IpNet::from_str("203.0.113.0/24").unwrap(),
                    protocol: Protocol::Tcp,
                    ports: vec![443],
                }],
            }),
        };
        let endpoint = |id: &str, subnet: &str, address: &str| Endpoint {
            id: id.into(),
            network: "egress-test".into(),
            subnet: subnet.into(),
            name: id.into(),
            address: IpAddr::from_str(address).unwrap(),
            attachment: vnet_core::EndpointAttachment::Namespace,
            mac: None,
            domain_uuid: None,
        };
        (
            config,
            vec![
                endpoint("client", "allowed", "10.42.1.2"),
                endpoint("database", "blocked", "10.42.2.2"),
            ],
        )
    }

    fn ipv6_fixture() -> (NetworkConfig, Vec<Endpoint>) {
        let (mut config, mut endpoints) = fixture();
        config.network.cidr = "2001:db8:42::/48".parse().unwrap();
        config.subnets[0].cidr = "2001:db8:42:1::/64".parse().unwrap();
        config.subnets[1].cidr = "2001:db8:42:2::/64".parse().unwrap();
        let gateway = config.gateway.as_mut().unwrap();
        gateway.nat = false;
        gateway.egress[0].destination = "2001:db8:ffff::/48".parse().unwrap();
        gateway.egress.push(EgressRuleSpec {
            name: "ping-v6".into(),
            source: "allowed".into(),
            destination: "2001:db8:ffff::/48".parse().unwrap(),
            protocol: Protocol::Icmp,
            ports: vec![],
        });
        endpoints[0].address = "2001:db8:42:1::2".parse().unwrap();
        endpoints[1].address = "2001:db8:42:2::2".parse().unwrap();
        (config, endpoints)
    }

    fn ingress_fixture(ipv4: bool, protocol: Protocol) -> (NetworkConfig, Vec<Endpoint>) {
        let (mut config, endpoints) = if ipv4 { fixture() } else { ipv6_fixture() };
        let gateway = config.gateway.as_mut().unwrap();
        gateway.nat = false;
        gateway.egress.clear();
        gateway.ingress = vec![vnet_core::IngressRuleSpec {
            endpoint: endpoints[0].name.clone(),
            external_address: if ipv4 {
                "192.0.2.10"
            } else {
                "2001:db8:ffff::10"
            }
            .parse()
            .unwrap(),
            protocol,
            external_port: 443,
            target_port: 3000,
        }];
        (config, endpoints)
    }

    #[test]
    fn ingress_translates_only_the_published_tuple_and_allows_its_replies() {
        for ipv4 in [true, false] {
            for (protocol, transport) in [(Protocol::Udp, "udp"), (Protocol::Tcp, "tcp")] {
                let (config, endpoints) = ingress_fixture(ipv4, protocol);
                let target = endpoints[0].address;
                let family = if ipv4 { "ip" } else { "ip6" };
                let external = config.gateway.as_ref().unwrap().ingress[0].external_address;
                let plan = build(&config, &endpoints).unwrap().unwrap();
                let mut script = String::new();
                append_nft(&mut script, &plan, &endpoints, |e| {
                    format!("rif-{}", e.name)
                });
                let translated = std::net::SocketAddr::new(target, 3000);
                assert!(script.contains(&format!(
                    "iifname \"uplink0\" {family} daddr {external} {transport} dport 443 dnat {family} to {translated}"
                )), "{script}");
                let accepts: Vec<_> = script
                    .lines()
                    .filter(|l| l.contains("forward ") && l.contains(" accept "))
                    .collect();
                assert!(accepts.iter().any(|l| l.contains("ct direction original")
                    && l.contains("iifname \"uplink0\" oifname \"rif-client\"")
                    && l.contains(&format!("{family} daddr {target} {transport} dport 3000"))));
                assert!(accepts.iter().any(|l| l.contains("ct direction reply")
                    && l.contains("iifname \"rif-client\" oifname \"uplink0\"")));
                assert!(accepts.iter().any(|l| l.contains("ct direction reply")
                    && l.contains(&format!("{transport} sport {}", translated.port()))));
                for line in accepts {
                    assert!(line.contains("ct status dnat"), "{line}");
                    assert!(
                        line.contains(&format!("ct original {family} daddr {external}")),
                        "{line}"
                    );
                    assert!(
                        line.contains(&format!("ct original protocol {transport}")),
                        "{line}"
                    );
                    assert!(!line.contains("ct original proto-dst"), "{line}");
                    assert!(
                        line.contains(&format!("ct reply {family} saddr {target}")),
                        "{line}"
                    );
                    assert!(!line.contains("ct reply proto-src"), "{line}");
                }
                assert!(!script.contains("ct reply proto-src"));
                assert!(!script.contains("masquerade"));
                assert!(plan.endpoint_authorized_family(&endpoints[0], target.is_ipv4()));
                assert!(!plan.endpoint_authorized_family(&endpoints[0], target.is_ipv6()));
                assert!(!plan.endpoint_authorized_family(&endpoints[1], target.is_ipv4()));
            }
        }
    }

    #[test]
    fn ingress_withdraws_unresolved_targets_and_rejects_wrong_target_family() {
        let (config, mut endpoints) = ingress_fixture(true, Protocol::Tcp);
        endpoints[0].network = "other".into();
        let plan = build(&config, &endpoints).unwrap().unwrap();
        assert!(!ready("missing-router", &config, Some(&plan), &endpoints).unwrap());
        assert!(plan.ingress[0].endpoint.is_none());
        assert!(!plan.endpoint_authorized_family(&endpoints[0], true));
        let script =
            super::super::firewall_script(&config, &endpoints[1..], Some(&plan), &[]).unwrap();
        assert!(!script.contains("dnat "));

        endpoints[0].network.clone_from(&config.network.name);
        endpoints[0].address = "2001:db8::1".parse().unwrap();
        assert!(build(&config, &endpoints).is_err());
    }

    #[test]
    fn ingress_attestation_requires_each_address_on_the_uplink() {
        for ipv4 in [true, false] {
            let (config, endpoints) = ingress_fixture(ipv4, Protocol::Tcp);
            let plan = build(&config, &endpoints).unwrap().unwrap();
            let address = plan.ingress[0].external.ip().to_string();
            let family = if ipv4 { "inet" } else { "inet6" };
            let other = if ipv4 {
                "192.0.2.11"
            } else {
                "2001:db8:ffff::11"
            };
            let link = br#"[{"ifname":"uplink0","ifalias":"vnet-gateway:egress-test","flags":["UP"],"linkinfo":{"info_kind":"veth"}}]"#;
            let route = br#"[{"dst":"default","dev":"uplink0"}]"#;
            for (device, ip, tentative, valid) in [
                ("uplink0", address.as_str(), false, true),
                ("other", address.as_str(), false, false),
                ("uplink0", other, false, false),
                ("uplink0", address.as_str(), true, false),
            ] {
                let addresses = serde_json::to_vec(&serde_json::json!([
                    {"ifname":device,"addr_info":[{"family":family,"local":ip,"tentative":tentative}]},
                    {"ifname":"uplink0","addr_info":[{"family":family,"local":other}]}
                ])).unwrap();
                let inventory = UplinkInventory {
                    links: link,
                    addresses_v4: &addresses,
                    addresses_v6: &addresses,
                    routes_v4: route,
                    routes_v6: route,
                };
                assert_eq!(
                    attest_inventory(
                        "egress-test",
                        "uplink0",
                        inventory,
                        RequiredFamilies {
                            ipv4: plan.ipv4,
                            ipv6: plan.ipv6,
                            ingress: &plan.ingress
                        }
                    )
                    .is_ok(),
                    valid
                );
            }
        }
    }

    #[test]
    fn ingress_orders_policy_denies_before_gateway_rules_and_protects_internal_allows() {
        let (mut config, endpoints) = ingress_fixture(true, Protocol::Tcp);
        for (name, action) in [
            ("permit", vnet_core::PolicyAction::Allow),
            ("reject", vnet_core::PolicyAction::Deny),
        ] {
            config.policies.push(vnet_core::PolicySpec {
                name: name.into(),
                action,
                source: "allowed".into(),
                destination: "blocked".into(),
                source_endpoint_id: None,
                destination_endpoint_id: None,
                protocol: Protocol::Tcp,
                ports: vec![3000],
            });
        }
        let plan = build(&config, &endpoints).unwrap();
        let script =
            super::super::firewall_script(&config, &endpoints, plan.as_ref(), &[]).unwrap();
        let positions = [
            "drop comment \"policy:reject\"",
            "ct status dnat",
            "drop comment \"gateway:drop-in\"",
            "drop comment \"gateway:drop-out\"",
            "accept comment \"policy:permit\"",
        ]
        .map(|needle| script.find(needle).unwrap());
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn inventory_skips_only_pure_vnet_observers() {
        let script = "add rule inet vnet forward counter accept comment \"policy:permit\"";
        let mut actual = serde_json::json!({"nftables":[
            {"rule":{"family":"inet","table":"vnet","chain":"forward","comment":"policy:permit"}},
            {"rule":{"family":"inet","table":"vnet","chain":"forward","expr":[
                {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"new"}},
                {"log":{"prefix":"v1:3:00000000000000000000000000000000:deny","group":7,"snaplen":0,"queue-threshold":1}}
            ]}}
        ]});
        assert!(rule_inventory_ready(script, &actual));
        actual["nftables"][1]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"drop":null}));
        assert!(!rule_inventory_ready(script, &actual));
    }

    #[test]
    #[ignore = "requires root, unshare and nftables"]
    fn ingress_firewall_is_accepted_by_the_kernel_and_detects_rule_drift() {
        for (ipv4, protocol) in [(true, Protocol::Tcp), (false, Protocol::Udp)] {
            let (config, endpoints) = ingress_fixture(ipv4, protocol);
            let plan = build(&config, &endpoints).unwrap();
            let script =
                super::super::firewall_script(&config, &endpoints, plan.as_ref(), &[]).unwrap();
            let output = super::super::checked_stdin(
                "unshare",
                &["-n", "sh", "-ec", "nft -f -; nft -j list table inet vnet"],
                &script,
            )
            .unwrap();
            let mut inventory: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(rule_inventory_ready(&script, &inventory));
            let rows = inventory["nftables"].as_array_mut().unwrap();
            let index = rows
                .iter()
                .position(|row| row["rule"]["chain"] == "prerouting")
                .unwrap();
            let dnat = rows.remove(index);
            assert!(!rule_inventory_ready(&script, &inventory));
            let rows = inventory["nftables"].as_array_mut().unwrap();
            rows.push(dnat);
            rows.push(serde_json::json!({"rule": {"chain":"prerouting", "expr":[]}}));
            assert!(!rule_inventory_ready(&script, &inventory));
        }
    }

    #[test]
    fn plan_authorizes_only_matching_ipv4_endpoint_subnets() {
        let (config, endpoints) = fixture();
        let plan = build(&config, &endpoints).unwrap().unwrap();

        assert_eq!(plan.uplink(), "uplink0");
        assert!(plan.endpoint_authorized_family(&endpoints[0], true));
        assert!(!plan.endpoint_authorized_family(&endpoints[1], true));
    }

    #[test]
    fn nft_rules_bind_egress_and_nat_to_the_uplink_and_original_tuple() {
        let (config, endpoints) = fixture();
        let plan = build(&config, &endpoints).unwrap().unwrap();
        let mut script = String::new();
        append_nft(&mut script, &plan, &endpoints, |endpoint| {
            format!("rif-{}", endpoint.name)
        });

        assert!(script.contains(
            "iifname \"rif-client\" oifname \"uplink0\" ct state new ip saddr 10.42.1.2 ip daddr 203.0.113.0/24 tcp dport { 443 } accept"
        ));
        assert!(script.contains(
            "ct state established ct direction reply iifname \"uplink0\" oifname \"rif-client\" ct original ip saddr 10.42.1.2 ct original ip daddr 203.0.113.0/24 ct original protocol tcp tcp sport { 443 } accept"
        ));
        assert!(script.contains(
            "ct state established ct direction original iifname \"rif-client\" oifname \"uplink0\" ct original ip saddr 10.42.1.2 ct original ip daddr 203.0.113.0/24 ct original protocol tcp tcp dport { 443 } accept"
        ));
        assert!(script.contains(
            "oifname \"uplink0\" ip saddr 10.42.1.2 ip daddr 203.0.113.0/24 tcp dport { 443 } masquerade"
        ));
        assert!(!script.contains("10.42.2.2"));
    }

    #[test]
    fn ipv6_egress_is_filtered_and_stateful_without_nat() {
        let (config, endpoints) = ipv6_fixture();
        let plan = build(&config, &endpoints).unwrap().unwrap();
        assert!(plan.endpoint_authorized_family(&endpoints[0], false));
        assert!(!plan.endpoint_authorized_family(&endpoints[1], false));

        let mut script = String::new();
        append_nft(&mut script, &plan, &endpoints, |endpoint| {
            format!("rif-{}", endpoint.name)
        });
        assert!(script.contains(
            "iifname \"rif-client\" oifname \"uplink0\" ct state new ip6 saddr 2001:db8:42:1::2 ip6 daddr 2001:db8:ffff::/48 tcp dport { 443 } accept"
        ));
        assert!(script.contains(
            "ct state established ct direction reply iifname \"uplink0\" oifname \"rif-client\" ct original ip6 saddr 2001:db8:42:1::2 ct original ip6 daddr 2001:db8:ffff::/48 ct original protocol tcp tcp sport { 443 } accept"
        ));
        assert!(script.contains(
            "ip6 saddr 2001:db8:42:1::2 ip6 daddr 2001:db8:ffff::/48 meta l4proto ipv6-icmp accept comment \"gateway:ping-v6:client\""
        ));
        assert!(script.contains("ct original protocol ipv6-icmp"));
        assert!(!script.contains("masquerade"));
        assert!(!script.contains("2001:db8:42:2::2"));
    }

    #[test]
    fn disabled_gateway_has_no_plan() {
        let (mut config, endpoints) = fixture();
        config.gateway = None;
        assert!(build(&config, &endpoints).unwrap().is_none());
    }

    #[test]
    fn uplink_attestation_requires_alias_virtual_kind_up_address_and_default_route() {
        let link = br#"[{"ifname":"uplink0","ifalias":"vnet-gateway:egress-test","flags":["BROADCAST","UP"],"linkinfo":{"info_kind":"veth"}}]"#;
        let address =
            br#"[{"ifname":"uplink0","addr_info":[{"family":"inet","local":"192.0.2.2"}]}]"#;
        let route = br#"[{"dst":"default","dev":"uplink0","type":"unicast"}]"#;
        let inventory = |links, addresses_v4, routes_v4| UplinkInventory {
            links,
            addresses_v4,
            routes_v4,
            addresses_v6: b"[]",
            routes_v6: b"[]",
        };
        let ipv4_only = RequiredFamilies {
            ipv4: true,
            ipv6: false,
            ingress: &[],
        };
        assert!(
            attest_inventory(
                "egress-test",
                "uplink0",
                inventory(link, address, route),
                ipv4_only
            )
            .is_ok()
        );

        for rejected in [
            br#"[{"ifname":"uplink0","ifalias":"wrong","flags":["UP"],"linkinfo":{"info_kind":"veth"}}]"#.as_slice(),
            br#"[{"ifname":"uplink0","ifalias":"vnet-gateway:egress-test","flags":["UP"],"linkinfo":{"info_kind":"ether"}}]"#.as_slice(),
            br#"[{"ifname":"uplink0","ifalias":"vnet-gateway:egress-test","flags":["BROADCAST"],"linkinfo":{"info_kind":"veth"}}]"#.as_slice(),
        ] {
            assert!(attest_inventory("egress-test", "uplink0", inventory(rejected, address, route), ipv4_only).is_err());
        }
        assert!(
            attest_inventory(
                "egress-test",
                "uplink0",
                inventory(link, b"[]", route),
                ipv4_only
            )
            .is_err()
        );
        assert!(
            attest_inventory(
                "egress-test",
                "uplink0",
                inventory(link, address, b"[]"),
                ipv4_only
            )
            .is_err()
        );
    }

    #[test]
    fn ipv6_uplink_attestation_requires_unicast_address_and_default_route() {
        let link = br#"[{"ifname":"uplink0","ifalias":"vnet-gateway:egress-test","flags":["UP"],"linkinfo":{"info_kind":"veth"}}]"#;
        let address =
            br#"[{"ifname":"uplink0","addr_info":[{"family":"inet6","local":"2001:db8::2"}]}]"#;
        let route = br#"[{"dst":"default","dev":"uplink0","type":"unicast"}]"#;
        let inventory = |addresses_v6, routes_v6| UplinkInventory {
            links: link,
            addresses_v4: b"[]",
            routes_v4: b"[]",
            addresses_v6,
            routes_v6,
        };
        let ipv6_only = RequiredFamilies {
            ipv4: false,
            ipv6: true,
            ingress: &[],
        };
        assert!(
            attest_inventory(
                "egress-test",
                "uplink0",
                inventory(address, route),
                ipv6_only
            )
            .is_ok()
        );
        assert!(
            attest_inventory("egress-test", "uplink0", inventory(b"[]", route), ipv6_only).is_err()
        );
        assert!(
            attest_inventory(
                "egress-test",
                "uplink0",
                inventory(address, b"[]"),
                ipv6_only
            )
            .is_err()
        );
    }

    #[test]
    fn endpoint_route_health_requires_expected_gateway_device_and_source() {
        let (_, endpoints) = fixture();
        let endpoint = &endpoints[0];
        let correct =
            br#"[{"dst":"default","gateway":"169.254.1.1","dev":"eth0","prefsrc":"10.42.1.2"}]"#;
        assert!(endpoint_routes_ready(endpoint, "169.254.1.1", true, correct).unwrap());
        for wrong in [
            br#"[{"dst":"default","gateway":"169.254.1.9","dev":"eth0","prefsrc":"10.42.1.2"}]"#
                .as_slice(),
            br#"[{"dst":"default","gateway":"169.254.1.1","dev":"eth1","prefsrc":"10.42.1.2"}]"#
                .as_slice(),
            br#"[{"dst":"default","gateway":"169.254.1.1","dev":"eth0"}]"#.as_slice(),
            br#"[{"dst":"default","gateway":"169.254.1.1","dev":"eth0","prefsrc":"10.42.1.2"},{"dst":"default","gateway":"192.0.2.1","dev":"eth1","prefsrc":"10.42.1.2"}]"#.as_slice(),
            br#"[{"dst":"default","gateway":"169.254.1.1","dev":"eth0","prefsrc":"10.42.1.2"},{"dst":"default","gateway":"169.254.1.1","dev":"eth0","prefsrc":"10.42.1.2"}]"#.as_slice(),
        ] {
            assert!(!endpoint_routes_ready(endpoint, "169.254.1.1", true, wrong).unwrap());
        }
        let absent = b"[]";
        assert!(endpoint_routes_ready(endpoint, "169.254.1.1", false, absent).unwrap());
        assert!(!endpoint_routes_ready(endpoint, "169.254.1.1", false, correct).unwrap());
        assert!(
            !endpoint_routes_ready(
                endpoint,
                "169.254.1.1",
                false,
                br#"[{"dst":"default","gateway":"192.0.2.1","dev":"eth1"}]"#
            )
            .unwrap()
        );
    }

    #[test]
    fn disabled_gateway_route_health_checks_only_namespace_attachments() {
        let (_, mut endpoints) = fixture();
        endpoints[1].attachment = EndpointAttachment::Docker;
        let inspected = std::cell::RefCell::new(Vec::new());
        assert!(
            endpoint_defaults_ready(&endpoints, |endpoint, ipv4| {
                inspected.borrow_mut().push((endpoint.name.clone(), ipv4));
                Ok(true)
            })
            .unwrap()
        );
        assert_eq!(
            inspected.into_inner(),
            [("client".into(), true), ("client".into(), false)]
        );

        endpoints[0].attachment = EndpointAttachment::VmTap;
        assert!(
            endpoint_defaults_ready(&endpoints, |_, _| {
                panic!("non-namespace endpoints have no managed namespace defaults")
            })
            .unwrap()
        );
    }

    #[test]
    #[ignore = "requires root, iproute2, nftables, curl, and python3"]
    fn provider_namespace_proves_nat_filtering_cleanup_and_missing_uplink_fail_closed() {
        use super::super::{
            checked, endpoint_name, ensure_namespace, gateway_ready, reconcile, remove_network,
            router_namespace_name,
        };
        use std::{fs, process::Command, thread, time::Duration};

        let pid = std::process::id();
        let network = format!("gateway-{pid}");
        let provider = format!("provider-{pid}");
        let root_forwarding = checked(
            "sysctl",
            &["-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"],
        )
        .unwrap()
        .stdout;
        let root_firewall = checked("nft", &["-s", "list", "ruleset"]).unwrap().stdout;
        let (mut config, mut endpoints) = fixture();
        config.network.name = network.clone();
        let rule = &mut config.gateway.as_mut().unwrap().egress[0];
        rule.destination = "192.0.2.0/24".parse().unwrap();
        rule.ports = vec![8443];
        config
            .gateway
            .as_mut()
            .unwrap()
            .egress
            .push(EgressRuleSpec {
                name: "ping-out".into(),
                source: "allowed".into(),
                destination: "192.0.2.0/24".parse().unwrap(),
                protocol: Protocol::Icmp,
                ports: vec![],
            });
        endpoints
            .iter_mut()
            .for_each(|endpoint| endpoint.network = network.clone());
        let router = router_namespace_name(&network);
        let a = format!("g{pid}a");
        let b = format!("g{pid}b");
        let temp = std::env::temp_dir().join(format!("vnet-gateway-{pid}"));
        fs::create_dir_all(&temp).unwrap();

        ensure_namespace(&router).unwrap();
        ensure_namespace(&provider).unwrap();
        checked(
            "ip",
            &["link", "add", &a, "type", "veth", "peer", "name", &b],
        )
        .unwrap();
        checked("ip", &["link", "set", &a, "netns", &router]).unwrap();
        checked("ip", &["link", "set", &b, "netns", &provider]).unwrap();
        checked("ip", &["-n", &router, "link", "set", &a, "name", "uplink0"]).unwrap();
        checked(
            "ip",
            &[
                "-n",
                &router,
                "link",
                "set",
                "dev",
                "uplink0",
                "alias",
                &format!("vnet-gateway:{network}"),
            ],
        )
        .unwrap();
        for (namespace, device, address) in [
            (router.as_str(), "uplink0", "192.0.2.2/24"),
            (provider.as_str(), b.as_str(), "192.0.2.1/24"),
        ] {
            checked(
                "ip",
                &["-n", namespace, "addr", "add", address, "dev", device],
            )
            .unwrap();
            checked("ip", &["-n", namespace, "link", "set", device, "up"]).unwrap();
        }
        checked(
            "ip",
            &[
                "-n",
                &router,
                "route",
                "add",
                "default",
                "via",
                "192.0.2.1",
                "dev",
                "uplink0",
            ],
        )
        .unwrap();

        reconcile(&config, &endpoints).unwrap();
        assert!(gateway_ready(&config, &endpoints).unwrap());
        let routes = |endpoint: &Endpoint| {
            checked(
                "ip",
                &[
                    "-j",
                    "-4",
                    "-n",
                    &endpoint_name(endpoint),
                    "route",
                    "show",
                    "default",
                ],
            )
            .unwrap()
            .stdout
        };
        assert_ne!(routes(&endpoints[0]), b"[]\n");
        assert_eq!(routes(&endpoints[1]), b"[]\n");
        let no_ipv6_default = checked(
            "ip",
            &[
                "-j",
                "-6",
                "-n",
                &endpoint_name(&endpoints[0]),
                "route",
                "show",
                "default",
            ],
        )
        .unwrap();
        assert_eq!(no_ipv6_default.stdout, b"[]\n");
        let nft_before = checked(
            "ip",
            &[
                "netns", "exec", &router, "nft", "-s", "list", "table", "inet", "vnet",
            ],
        )
        .unwrap()
        .stdout;
        let route_before = routes(&endpoints[0]);
        reconcile(&config, &endpoints).unwrap();
        let nft_after = checked(
            "ip",
            &[
                "netns", "exec", &router, "nft", "-s", "list", "table", "inet", "vnet",
            ],
        )
        .unwrap()
        .stdout;
        assert_eq!(nft_after, nft_before);
        assert_eq!(routes(&endpoints[0]), route_before);

        checked(
            "ip",
            &[
                "netns",
                "exec",
                &endpoint_name(&endpoints[0]),
                "ping",
                "-c",
                "1",
                "-W",
                "2",
                "192.0.2.1",
            ],
        )
        .unwrap();

        let server = r#"import socket,sys
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('192.0.2.1',int(sys.argv[2])));s.listen(1);s.settimeout(3)
try:
 c,a=s.accept();open(sys.argv[1],'w').write(a[0]);c.recv(4096);c.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok');c.close()
except TimeoutError:open(sys.argv[1],'w').write('blocked')
"#;
        let run_server = |path: &std::path::Path, port: &str| {
            Command::new("ip")
                .args(["netns", "exec", &provider, "python3", "-u", "-c", server])
                .arg(path)
                .arg(port)
                .spawn()
                .unwrap()
        };
        let allowed_path = temp.join("allowed");
        let mut allowed_server = run_server(&allowed_path, "8443");
        thread::sleep(Duration::from_millis(500));
        checked(
            "ip",
            &[
                "netns",
                "exec",
                &endpoint_name(&endpoints[0]),
                "curl",
                "-fsS",
                "--max-time",
                "2",
                "http://192.0.2.1:8443/",
            ],
        )
        .unwrap();
        assert!(allowed_server.wait().unwrap().success());
        assert_eq!(fs::read_to_string(&allowed_path).unwrap(), "192.0.2.2");

        let denied_path = temp.join("denied");
        let mut denied_server = run_server(&denied_path, "8444");
        thread::sleep(Duration::from_millis(500));
        let denied = Command::new("ip")
            .args([
                "netns",
                "exec",
                &endpoint_name(&endpoints[0]),
                "curl",
                "-fsS",
                "--max-time",
                "1",
                "http://192.0.2.1:8444/",
            ])
            .status()
            .unwrap();
        assert!(!denied.success());
        assert!(denied_server.wait().unwrap().success());
        assert_eq!(fs::read_to_string(&denied_path).unwrap(), "blocked");

        let mut disabled = config.clone();
        disabled.gateway = None;
        reconcile(&disabled, &endpoints).unwrap();
        assert_eq!(routes(&endpoints[0]), b"[]\n");
        let disabled_firewall = checked(
            "ip",
            &[
                "netns", "exec", &router, "nft", "-s", "list", "table", "inet", "vnet",
            ],
        )
        .unwrap();
        let disabled_firewall = String::from_utf8(disabled_firewall.stdout).unwrap();
        assert!(!disabled_firewall.contains("gateway:"));
        assert!(!disabled_firewall.contains("chain postrouting"));
        reconcile(&config, &endpoints).unwrap();
        checked("ip", &["-n", &router, "link", "del", "uplink0"]).unwrap();
        assert!(reconcile(&config, &endpoints).is_err());
        let forwarding = checked(
            "ip",
            &[
                "netns",
                "exec",
                &router,
                "sysctl",
                "-n",
                "net.ipv4.ip_forward",
                "net.ipv6.conf.all.forwarding",
            ],
        )
        .unwrap();
        assert_eq!(forwarding.stdout, b"0\n0\n");

        remove_network(&network, &endpoints).unwrap();
        checked("ip", &["netns", "del", &provider]).unwrap();
        assert_eq!(
            checked(
                "sysctl",
                &["-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"],
            )
            .unwrap()
            .stdout,
            root_forwarding
        );
        assert_eq!(
            checked("nft", &["-s", "list", "ruleset"]).unwrap().stdout,
            root_firewall
        );
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    #[ignore = "requires root, iproute2, nftables, curl, and python3"]
    fn provider_namespace_proves_routed_ipv6_egress_without_nat() {
        use super::super::{
            checked, endpoint_name, ensure_namespace, gateway_ready, reconcile, remove_network,
            router_namespace_name,
        };
        use std::{fs, process::Command, thread, time::Duration};

        let pid = std::process::id();
        let network = format!("gateway-v6-{pid}");
        let provider = format!("provider-v6-{pid}");
        let router = router_namespace_name(&network);
        let endpoint = Endpoint {
            id: format!("endpoint-{pid}"),
            network: network.clone(),
            subnet: "workloads".into(),
            name: "client".into(),
            address: "2001:db8:42:1::2".parse().unwrap(),
            attachment: vnet_core::EndpointAttachment::Namespace,
            mac: None,
            domain_uuid: None,
        };
        let config = NetworkConfig {
            network: vnet_core::NetworkSpec {
                name: network.clone(),
                cidr: "2001:db8:42::/48".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![vnet_core::SubnetSpec {
                name: "workloads".into(),
                cidr: "2001:db8:42:1::/64".parse().unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: Some(GatewaySpec {
                enabled: true,
                node_identity: None,
                nat: false,
                uplink_interface: Some("uplink0".into()),
                ingress: vec![],
                egress: vec![
                    EgressRuleSpec {
                        name: "https-v6".into(),
                        source: "workloads".into(),
                        destination: "2001:db8:99::1/128".parse().unwrap(),
                        protocol: Protocol::Tcp,
                        ports: vec![8443],
                    },
                    EgressRuleSpec {
                        name: "ping-v6".into(),
                        source: "workloads".into(),
                        destination: "2001:db8:99::1/128".parse().unwrap(),
                        protocol: Protocol::Icmp,
                        ports: vec![],
                    },
                ],
            }),
        };
        let endpoints = [endpoint];
        let a = format!("q{pid}a");
        let b = format!("q{pid}b");
        let temp = std::env::temp_dir().join(format!("vnet-gateway-v6-{pid}"));
        fs::create_dir_all(&temp).unwrap();

        ensure_namespace(&router).unwrap();
        ensure_namespace(&provider).unwrap();
        checked(
            "ip",
            &["link", "add", &a, "type", "veth", "peer", "name", &b],
        )
        .unwrap();
        checked("ip", &["link", "set", &a, "netns", &router]).unwrap();
        checked("ip", &["link", "set", &b, "netns", &provider]).unwrap();
        checked("ip", &["-n", &router, "link", "set", &a, "name", "uplink0"]).unwrap();
        checked(
            "ip",
            &[
                "-n",
                &router,
                "link",
                "set",
                "dev",
                "uplink0",
                "alias",
                &format!("vnet-gateway:{network}"),
            ],
        )
        .unwrap();
        for (namespace, device, address) in [
            (router.as_str(), "uplink0", "2001:db8:99::2/64"),
            (provider.as_str(), b.as_str(), "2001:db8:99::1/64"),
        ] {
            checked(
                "ip",
                &[
                    "-n", namespace, "-6", "addr", "add", address, "dev", device, "nodad",
                ],
            )
            .unwrap();
            checked("ip", &["-n", namespace, "link", "set", device, "up"]).unwrap();
        }
        checked(
            "ip",
            &[
                "-n",
                &router,
                "-6",
                "route",
                "add",
                "default",
                "via",
                "2001:db8:99::1",
                "dev",
                "uplink0",
            ],
        )
        .unwrap();
        checked(
            "ip",
            &[
                "-n",
                &provider,
                "-6",
                "route",
                "add",
                "2001:db8:42:1::/64",
                "via",
                "2001:db8:99::2",
                "dev",
                &b,
            ],
        )
        .unwrap();

        reconcile(&config, &endpoints).unwrap();
        assert!(gateway_ready(&config, &endpoints).unwrap());
        let endpoint_ns = endpoint_name(&endpoints[0]);
        let routes = checked(
            "ip",
            &["-j", "-6", "-n", &endpoint_ns, "route", "show", "default"],
        )
        .unwrap();
        assert_ne!(routes.stdout, b"[]\n");
        let firewall = checked(
            "ip",
            &[
                "netns", "exec", &router, "nft", "-s", "list", "table", "inet", "vnet",
            ],
        )
        .unwrap();
        let firewall = String::from_utf8(firewall.stdout).unwrap();
        assert!(firewall.contains("gateway:https-v6:"), "{firewall}");
        assert!(!firewall.contains("masquerade"));

        // Resolve the router and provider neighbors before checking TCP. The
        // first IPv6 packet may be consumed by neighbor discovery.
        checked(
            "ip",
            &[
                "netns",
                "exec",
                &endpoint_ns,
                "ping",
                "-6",
                "-c",
                "3",
                "-W",
                "2",
                "2001:db8:99::1",
            ],
        )
        .unwrap();

        let server = r#"import socket,sys
s=socket.socket(socket.AF_INET6);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('2001:db8:99::1',int(sys.argv[2])));s.listen(1);s.settimeout(3)
try:
 c,a=s.accept();open(sys.argv[1],'w').write(a[0]);c.recv(4096);c.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok');c.close()
except TimeoutError:open(sys.argv[1],'w').write('blocked')
"#;
        let run_server = |path: &std::path::Path, port: &str| {
            Command::new("ip")
                .args(["netns", "exec", &provider, "python3", "-u", "-c", server])
                .arg(path)
                .arg(port)
                .spawn()
                .unwrap()
        };
        let allowed_path = temp.join("allowed");
        let mut allowed_server = run_server(&allowed_path, "8443");
        thread::sleep(Duration::from_millis(500));
        checked(
            "ip",
            &[
                "netns",
                "exec",
                &endpoint_ns,
                "curl",
                "-g",
                "-fsS",
                "--max-time",
                "2",
                "http://[2001:db8:99::1]:8443/",
            ],
        )
        .unwrap();
        assert!(allowed_server.wait().unwrap().success());
        assert_eq!(
            fs::read_to_string(&allowed_path).unwrap(),
            "2001:db8:42:1::2"
        );

        let denied_path = temp.join("denied");
        let mut denied_server = run_server(&denied_path, "8444");
        thread::sleep(Duration::from_millis(500));
        let denied = Command::new("ip")
            .args([
                "netns",
                "exec",
                &endpoint_ns,
                "curl",
                "-g",
                "-fsS",
                "--max-time",
                "1",
                "http://[2001:db8:99::1]:8444/",
            ])
            .status()
            .unwrap();
        assert!(!denied.success());
        assert!(denied_server.wait().unwrap().success());
        assert_eq!(fs::read_to_string(&denied_path).unwrap(), "blocked");

        remove_network(&network, &endpoints).unwrap();
        checked("ip", &["netns", "del", &provider]).unwrap();
        fs::remove_dir_all(temp).unwrap();
    }
}
