use crate::{InterfaceName, OverlayContext, PrivateKey, PublicKey, SocketNamespace};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    net::SocketAddr,
    process::{Command, Output, Stdio},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackendState {
    /// The interface exists and is administratively up.
    pub interface_configured: bool,
    pub local_public_key: Option<PublicKey>,
    pub listen_port: Option<u16>,
    pub local_addresses: BTreeSet<IpNet>,
    pub peers: BTreeSet<PeerState>,
    /// Managed direct routes, including tagged routes whose peer has disappeared.
    pub routes: BTreeSet<ObservedRoute>,
    /// Destinations occupied by foreign or protected routes in this table.
    pub reserved_prefixes: BTreeSet<IpNet>,
    /// Connected kernel routes on this device, matched to an inspected interface address.
    pub connected_prefixes: BTreeSet<IpNet>,
    /// A foreign unicast default occupies only the exact default destination.
    pub unicast_defaults: BTreeSet<IpNet>,
    /// Managed routes whose deletion selectors also match another inspected row.
    pub ambiguous_routes: BTreeSet<ObservedRoute>,
    /// Untagged direct routes on the dedicated device without a current peer.
    /// They may serve an exact active authorization, but are never deleted on sight.
    pub unclaimed_legacy_prefixes: BTreeSet<IpNet>,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PeerState {
    pub public_key: PublicKey,
    pub endpoint: Option<SocketAddr>,
    pub allowed_prefixes: BTreeSet<IpNet>,
    pub persistent_keepalive: Option<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteState {
    pub prefix: IpNet,
    pub peer: PublicKey,
}

/// The kernel attributes used to identify a route in the inspected namespace.
/// The Linux backend normalizes boot and kernel protocol names to their numbers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservedRoute {
    pub prefix: IpNet,
    pub table: u32,
    pub device: InterfaceName,
    pub protocol: String,
    pub metric: Option<u32>,
    pub route_type: String,
    pub scope: Option<String>,
}

impl ObservedRoute {
    fn tagged(&self) -> bool {
        self.protocol == OVERLAY_ROUTE_PROTOCOL && self.metric == Some(OVERLAY_ROUTE_METRIC)
    }

    fn legacy(&self) -> bool {
        self.protocol == "3"
            && match self.prefix {
                IpNet::V4(_) => self.metric.unwrap_or(0) == 0,
                IpNet::V6(_) => self.metric == Some(1024),
            }
    }

    fn direct_unicast(&self) -> bool {
        self.route_type == "unicast"
            && match self.prefix {
                IpNet::V4(_) => self.scope.as_deref() == Some("link"),
                IpNet::V6(_) => matches!(self.scope.as_deref(), None | Some("global")),
            }
    }

    fn wildcard_metric(&self) -> bool {
        matches!(self.prefix, IpNet::V4(_)) && self.legacy()
    }
}

pub trait Backend {
    type Error: std::error::Error + Send + Sync + 'static;
    fn inspect(&mut self, context: &OverlayContext) -> Result<BackendState, Self::Error>;
    fn configure_interface(
        &mut self,
        context: &OverlayContext,
        key: &PrivateKey,
        port: Option<u16>,
    ) -> Result<(), Self::Error>;
    fn upsert_address(
        &mut self,
        context: &OverlayContext,
        address: IpNet,
    ) -> Result<(), Self::Error>;
    fn remove_address(
        &mut self,
        context: &OverlayContext,
        address: IpNet,
    ) -> Result<(), Self::Error>;
    fn upsert_peer(
        &mut self,
        context: &OverlayContext,
        peer: &PeerState,
    ) -> Result<(), Self::Error>;
    fn remove_peer(&mut self, context: &OverlayContext, key: &PublicKey)
    -> Result<(), Self::Error>;
    fn upsert_route(
        &mut self,
        context: &OverlayContext,
        route: &RouteState,
    ) -> Result<(), Self::Error>;
    fn remove_route(
        &mut self,
        context: &OverlayContext,
        route: &ObservedRoute,
    ) -> Result<(), Self::Error>;
}

/// Production Linux backend using only direct argv-based process execution.
/// Inspection uses individual non-secret `wg show` fields and `ip`; it never requests private keys.
#[derive(Default)]
pub struct LinuxBackend;
impl LinuxBackend {
    pub fn new() -> Self {
        Self
    }
    fn command_in(namespace: Option<&str>, program: &str) -> Command {
        if let Some(namespace) = namespace {
            let mut command = Command::new("ip");
            command.args(["netns", "exec", namespace, program]);
            command
        } else {
            Command::new(program)
        }
    }
    fn command(context: &OverlayContext, program: &str) -> Command {
        Self::command_in(context.namespace(), program)
    }
    fn socket_namespace(context: &OverlayContext) -> Option<&str> {
        match context.socket_namespace() {
            SocketNamespace::Interface => context.namespace(),
            SocketNamespace::Root => None,
            SocketNamespace::Named(namespace) => Some(namespace.as_str()),
        }
    }
    fn output(mut command: Command) -> io::Result<Output> {
        command.output()
    }
    fn checked(command: Command) -> io::Result<()> {
        let output = Self::output(command)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error(output))
        }
    }
    fn checked_text(command: Command) -> io::Result<String> {
        let output = Self::output(command)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(output))
        }
    }
    fn set_key_and_port(
        namespace: Option<&str>,
        interface: &str,
        key: &PrivateKey,
        port: Option<u16>,
    ) -> io::Result<()> {
        let mut command = Self::command_in(namespace, "wg");
        command.args([
            "set",
            interface,
            "private-key",
            "/dev/stdin",
            "listen-port",
            &port.unwrap_or(0).to_string(),
        ]);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = command.spawn()?;
        let write_result = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("wg stdin unavailable"))
            .and_then(|mut stdin| stdin.write_all(key.expose_secret().as_bytes()));
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(command_error(output));
        }
        write_result
    }
    fn interface_is_up(namespace: Option<&str>, interface: &str) -> io::Result<Option<bool>> {
        let mut command = Self::command_in(namespace, "ip");
        command.args(["-o", "link", "show", "dev", interface]);
        let output = Self::output(command)?;
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let flags = stdout
                .split_once('<')
                .and_then(|(_, tail)| tail.split_once('>'))
                .map(|(flags, _)| flags)
                .ok_or_else(|| invalid("invalid interface flags"))?;
            Ok(Some(flags.split(',').any(|flag| flag == "UP")))
        } else if String::from_utf8_lossy(&output.stderr).contains("does not exist")
            || String::from_utf8_lossy(&output.stderr).contains("Cannot find device")
        {
            Ok(None)
        } else {
            Err(command_error(output))
        }
    }
}
impl Backend for LinuxBackend {
    type Error = io::Error;
    fn inspect(&mut self, context: &OverlayContext) -> io::Result<BackendState> {
        let mut state = BackendState::default();
        if let Some(up) = Self::interface_is_up(context.namespace(), context.interface().as_str())?
        {
            let mut addresses = Self::command(context, "ip");
            addresses.args(["-o", "address", "show", "dev", context.interface().as_str()]);
            state.interface_configured = up;
            state.local_addresses = parse_addresses(&Self::checked_text(addresses)?)?;
            (state.local_public_key, state.listen_port, state.peers) = inspect_wg(context)?;
        }
        let owners = state
            .peers
            .iter()
            .flat_map(|peer| peer.allowed_prefixes.iter().copied())
            .collect();
        for (family, default) in [("-4", "0.0.0.0/0"), ("-6", "::/0")] {
            inspect_routes(
                &route_dump(context, family, None)?,
                context,
                default,
                &owners,
                &mut state,
            )?;
        }
        Ok(state)
    }
    fn configure_interface(
        &mut self,
        context: &OverlayContext,
        key: &PrivateKey,
        port: Option<u16>,
    ) -> io::Result<()> {
        let socket_namespace = Self::socket_namespace(context);
        let target_namespace = context.namespace();
        let interface = context.interface().as_str();
        let target_exists = Self::interface_is_up(target_namespace, interface)?.is_some();
        if !target_exists {
            if socket_namespace != target_namespace
                && Self::interface_is_up(socket_namespace, interface)?.is_some()
            {
                let namespace = socket_namespace.unwrap_or("root");
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("interface {interface} already exists in the {namespace} namespace"),
                ));
            }
            let mut add = Self::command_in(socket_namespace, "ip");
            add.args([
                "link",
                "add",
                "dev",
                context.interface().as_str(),
                "type",
                "wireguard",
            ]);
            Self::checked(add)?;
        }
        let configure_namespace = if target_exists {
            target_namespace
        } else {
            socket_namespace
        };
        let setup =
            Self::set_key_and_port(configure_namespace, interface, key, port).and_then(|()| {
                if !target_exists && socket_namespace != target_namespace {
                    let mut move_interface = Self::command_in(socket_namespace, "ip");
                    let target = target_namespace.unwrap_or("1");
                    move_interface.args(["link", "set", "dev", interface, "netns", target]);
                    Self::checked(move_interface)?;
                }
                Ok(())
            });
        if let Err(error) = setup {
            if !target_exists {
                let mut delete = Self::command_in(socket_namespace, "ip");
                delete.args(["link", "del", "dev", interface]);
                if let Err(rollback) = Self::checked(delete) {
                    return Err(io::Error::new(
                        error.kind(),
                        format!("{error}; cleanup of new interface {interface} failed: {rollback}"),
                    ));
                }
            }
            return Err(error);
        }
        let mut up = Self::command(context, "ip");
        up.args(["link", "set", "dev", context.interface().as_str(), "up"]);
        Self::checked(up)
    }
    fn upsert_address(&mut self, context: &OverlayContext, address: IpNet) -> io::Result<()> {
        let mut c = Self::command(context, "ip");
        c.args([
            "address",
            "replace",
            &address.to_string(),
            "dev",
            context.interface().as_str(),
        ]);
        Self::checked(c)
    }
    fn remove_address(&mut self, context: &OverlayContext, address: IpNet) -> io::Result<()> {
        let mut c = Self::command(context, "ip");
        c.args([
            "address",
            "del",
            &address.to_string(),
            "dev",
            context.interface().as_str(),
        ]);
        Self::checked(c)
    }
    fn upsert_peer(&mut self, context: &OverlayContext, peer: &PeerState) -> io::Result<()> {
        let mut c = Self::command(context, "wg");
        c.args([
            "set",
            context.interface().as_str(),
            "peer",
            peer.public_key.as_str(),
            "allowed-ips",
        ]);
        c.arg(
            peer.allowed_prefixes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
        if let Some(v) = peer.endpoint {
            c.args(["endpoint", &v.to_string()]);
        }
        c.args([
            "persistent-keepalive",
            &peer.persistent_keepalive.unwrap_or(0).to_string(),
        ]);
        Self::checked(c)
    }
    fn remove_peer(&mut self, context: &OverlayContext, key: &PublicKey) -> io::Result<()> {
        let mut c = Self::command(context, "wg");
        c.args([
            "set",
            context.interface().as_str(),
            "peer",
            key.as_str(),
            "remove",
        ]);
        Self::checked(c)
    }
    fn upsert_route(&mut self, context: &OverlayContext, route: &RouteState) -> io::Result<()> {
        let mut c = Self::command(context, "ip");
        c.args([
            "route",
            "add",
            &route.prefix.to_string(),
            "proto",
            OVERLAY_ROUTE_PROTOCOL,
            "metric",
            &OVERLAY_ROUTE_METRIC.to_string(),
            "dev",
            context.interface().as_str(),
            "table",
            &context.route_table().to_string(),
        ]);
        Self::checked(c)
    }
    fn remove_route(&mut self, context: &OverlayContext, route: &ObservedRoute) -> io::Result<()> {
        if &route.device != context.interface()
            || route.table != context.route_table()
            || !route.direct_unicast()
            || !(route.tagged() || route.legacy())
        {
            return Err(invalid(
                "route does not match managed attributes in this context",
            ));
        }
        let (family, default) = match route.prefix {
            IpNet::V4(_) => ("-4", "0.0.0.0/0"),
            IpNet::V6(_) => ("-6", "::/0"),
        };
        let mut fresh = BackendState::default();
        inspect_routes(
            &route_dump(context, family, Some(route.prefix))?,
            context,
            default,
            &[route.prefix].into(),
            &mut fresh,
        )?;
        if fresh.ambiguous_routes.contains(route) || !fresh.routes.contains(route) {
            return Err(io::Error::other(format!(
                "ambiguous or changed route {}",
                route.prefix
            )));
        }
        let mut c = Self::command(context, "ip");
        c.args([
            "route",
            "del",
            &route.route_type,
            &route.prefix.to_string(),
            "dev",
            route.device.as_str(),
            "table",
            &route.table.to_string(),
            "proto",
            &route.protocol,
        ]);
        if let Some(metric) = route.metric {
            c.args(["metric", &metric.to_string()]);
        }
        // iproute2 omits universe scope in its compact JSON output.
        c.args(["scope", route.scope.as_deref().unwrap_or("global")]);
        Self::checked(c)
    }
}

fn inspect_wg(
    context: &OverlayContext,
) -> io::Result<(Option<PublicKey>, Option<u16>, BTreeSet<PeerState>)> {
    fn query(context: &OverlayContext, field: &str) -> io::Result<String> {
        let mut c = LinuxBackend::command(context, "wg");
        c.args(["show", context.interface().as_str(), field]);
        LinuxBackend::checked_text(c)
    }
    let local_public_key = query(context, "public-key")?.trim().to_owned();
    let local_public_key = if local_public_key.is_empty() || local_public_key == "(none)" {
        None
    } else {
        Some(PublicKey::parse(local_public_key).map_err(|_| invalid("invalid wg public key"))?)
    };
    let raw_port: u16 = query(context, "listen-port")?
        .trim()
        .parse()
        .map_err(|_| invalid("invalid wg listen port"))?;
    let endpoints = parse_peer_values(&query(context, "endpoints")?);
    let allowed = parse_peer_values(&query(context, "allowed-ips")?);
    let keepalives = parse_peer_values(&query(context, "persistent-keepalive")?);
    let mut peers = BTreeSet::new();
    for line in query(context, "peers")?
        .lines()
        .filter(|line| !line.is_empty())
    {
        let key = PublicKey::parse(line).map_err(|_| invalid("invalid wg public key"))?;
        let endpoint = endpoints
            .get(line)
            .filter(|v| v.as_str() != "(none)")
            .map(|v| v.parse().map_err(|_| invalid("invalid wg endpoint")))
            .transpose()?;
        let prefixes = allowed.get(line).map(String::as_str).unwrap_or("(none)");
        let allowed_prefixes = prefixes
            .split_whitespace()
            .filter(|v| *v != "(none)")
            .map(|v| v.parse().map_err(|_| invalid("invalid wg allowed-ip")))
            .collect::<Result<_, _>>()?;
        let keepalive = keepalives
            .get(line)
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|v| *v != 0);
        peers.insert(PeerState {
            public_key: key,
            endpoint,
            allowed_prefixes,
            persistent_keepalive: keepalive,
        });
    }
    Ok((local_public_key, (raw_port != 0).then_some(raw_port), peers))
}
fn parse_peer_values(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}
fn parse_addresses(text: &str) -> io::Result<BTreeSet<IpNet>> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            f.iter()
                .position(|v| *v == "inet" || *v == "inet6")
                .and_then(|i| f.get(i + 1))
                .copied()
        })
        .map(|s| s.parse().map_err(|_| invalid("invalid interface address")))
        .collect()
}
// Private routing-protocol number for routes created on vNET's dedicated device.
const OVERLAY_ROUTE_PROTOCOL: &str = "242";
const OVERLAY_ROUTE_METRIC: u32 = 4242;

fn route_dump(context: &OverlayContext, family: &str, prefix: Option<IpNet>) -> io::Result<String> {
    let mut command = LinuxBackend::command(context, "ip");
    // A fresh namespace may not yet have a table in the selected family.
    command.args(["-N", "-d", "-j", family, "route", "show", "table", "all"]);
    if let Some(prefix) = prefix {
        command.args(["exact", &prefix.to_string()]);
    }
    LinuxBackend::checked_text(command)
}

// iproute2 versions render identifiers as names, numeric strings or numbers.
fn route_label(row: &serde_json::Value, field: &str) -> io::Result<Option<String>> {
    match row.get(field) {
        None => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        Some(value) if value.is_u64() => Ok(Some(value.to_string())),
        _ => Err(invalid("invalid route attribute")),
    }
}

fn plain_attributes(row: &serde_json::Value, kernel: bool) -> bool {
    const DIRECT_FIELDS: &[&str] = &[
        "type", "dst", "dev", "table", "protocol", "scope", "metric", "flags", "pref",
    ];
    row.as_object().is_some_and(|fields| {
        fields
            .keys()
            .all(|key| DIRECT_FIELDS.contains(&key.as_str()) || (kernel && key == "prefsrc"))
    }) && row.get("flags").is_none_or(|flags| {
        flags
            .as_array()
            .is_some_and(|flags| flags.iter().all(|flag| flag == "linkdown"))
    }) && row.get("pref").is_none_or(|pref| pref == "medium")
}

fn connected_route(
    route: &ObservedRoute,
    row: &serde_json::Value,
    addresses: &BTreeSet<IpNet>,
) -> bool {
    let kernel_metric = match route.prefix {
        IpNet::V4(_) => route.metric.unwrap_or(0) == 0,
        IpNet::V6(_) => route.metric == Some(256),
    };
    route.protocol == "2"
        && kernel_metric
        && addresses.iter().any(|address| {
            address.trunc() == route.prefix
                && match row.get("prefsrc") {
                    None => matches!(route.prefix, IpNet::V6(_)),
                    Some(src) => {
                        src.as_str()
                            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                            == Some(address.addr())
                    }
                }
        })
}

pub(super) fn inspect_routes(
    text: &str,
    context: &OverlayContext,
    default: &str,
    owners: &BTreeSet<IpNet>,
    state: &mut BackendState,
) -> io::Result<()> {
    let rows: Vec<serde_json::Value> = serde_json::from_str(text).map_err(io::Error::other)?;
    // Table and device are scoped below. Keep duplicate rows, including routes
    // with forwarding attributes absent from the deletion command.
    let mut metrics_by_destination = BTreeMap::<(IpNet, String), Vec<u32>>::new();
    for row in rows {
        let table = match route_label(&row, "table")?.as_deref() {
            None | Some("main") => 254,
            Some("local") => 255,
            Some("default") => 253,
            Some(value) => value
                .parse()
                .map_err(|_| invalid("invalid route table identifier"))?,
        };
        if table != context.route_table() {
            continue;
        }
        let dst = row["dst"]
            .as_str()
            .ok_or_else(|| invalid("missing route destination"))?;
        let dst = if dst == "default" { default } else { dst };
        let prefix = dst
            .parse::<IpNet>()
            .or_else(|_| dst.parse::<std::net::IpAddr>().map(IpNet::from))
            .map_err(|_| invalid("invalid route destination"))?;
        let protocol = match route_label(&row, "protocol")?.as_deref() {
            None | Some("boot") => "3",
            Some("kernel") => "2",
            Some(value) => value,
        }
        .to_owned();
        let route_type = match route_label(&row, "type")?.as_deref() {
            None | Some("1") => "unicast",
            Some(value) => value,
        }
        .to_owned();
        let scope = route_label(&row, "scope")?.map(|s| match s.as_str() {
            "253" => "link".into(),
            "0" | "universe" => "global".into(),
            _ => s,
        });
        let metric = route_label(&row, "metric")?
            .map(|s| {
                s.parse::<u32>()
                    .map_err(|_| invalid("invalid route metric"))
            })
            .transpose()?;
        let on_device = row["dev"].as_str() == Some(context.interface().as_str());
        let ipv6 = matches!(prefix, IpNet::V6(_));
        // IPv6 handles nexthop objects before it compares the output interface,
        // even if iproute2 expands the object into a different top-level dev.
        let matches_device = on_device
            || row["nexthops"].as_array().is_some_and(|hops| {
                hops.iter()
                    .any(|hop| hop["dev"].as_str() == Some(context.interface().as_str()))
            })
            || (row.get("nhid").is_some() && (ipv6 || row.get("dev").is_none()));
        // Tagged IPv4 deletes explicitly select unicast and link scope. Keep
        // the broader destination/device/protocol check for legacy IPv4 boot routes.
        let matches_type_and_scope = ipv6
            || protocol == "3"
            || (route_type == "unicast" && scope.as_deref() == Some("link"));
        if matches_device && matches_type_and_scope {
            metrics_by_destination
                .entry((prefix, protocol.clone()))
                .or_default()
                .push(metric.unwrap_or(0));
        }
        if on_device {
            let route = ObservedRoute {
                prefix,
                table,
                device: context.interface().clone(),
                protocol,
                metric,
                route_type: route_type.clone(),
                scope,
            };
            if route.direct_unicast() && plain_attributes(&row, route.protocol == "2") {
                if connected_route(&route, &row, &state.local_addresses) {
                    state.connected_prefixes.insert(prefix);
                    continue;
                }
                if route.tagged() || (route.legacy() && owners.contains(&prefix)) {
                    state.routes.insert(route);
                    continue;
                }
                if route.legacy() {
                    state.unclaimed_legacy_prefixes.insert(prefix);
                    continue;
                }
            }
        }
        if prefix.prefix_len() == 0 && route_type == "unicast" {
            state.unicast_defaults.insert(prefix);
        } else {
            state.reserved_prefixes.insert(prefix);
        }
    }
    for route in &state.routes {
        if let Some(metrics) = metrics_by_destination.get(&(route.prefix, route.protocol.clone())) {
            let matches = metrics
                .iter()
                .filter(|metric| route.wildcard_metric() || Some(**metric) == route.metric);
            if matches.take(2).count() == 2 {
                state.ambiguous_routes.insert(route.clone());
            }
        }
    }
    Ok(())
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn command_error(output: Output) -> io::Error {
    io::Error::other(format!(
        "network command failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}
