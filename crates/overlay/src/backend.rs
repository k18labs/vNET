use crate::{OverlayContext, PrivateKey, PublicKey, SocketNamespace};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    net::SocketAddr,
    process::{Command, Output, Stdio},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackendState {
    pub interface_configured: bool,
    pub local_public_key: Option<PublicKey>,
    pub listen_port: Option<u16>,
    pub local_addresses: BTreeSet<IpNet>,
    pub peers: BTreeSet<PeerState>,
    pub routes: BTreeSet<RouteState>,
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
        route: &RouteState,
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
    fn interface_exists(context: &OverlayContext) -> io::Result<bool> {
        Self::interface_exists_in(context.namespace(), context.interface().as_str())
    }
    fn interface_exists_in(namespace: Option<&str>, interface: &str) -> io::Result<bool> {
        let mut command = Self::command_in(namespace, "ip");
        command.args(["link", "show", "dev", interface]);
        let output = Self::output(command)?;
        if output.status.success() {
            Ok(true)
        } else if String::from_utf8_lossy(&output.stderr).contains("does not exist")
            || String::from_utf8_lossy(&output.stderr).contains("Cannot find device")
        {
            Ok(false)
        } else {
            Err(command_error(output))
        }
    }
}
impl Backend for LinuxBackend {
    type Error = io::Error;
    fn inspect(&mut self, context: &OverlayContext) -> io::Result<BackendState> {
        if !Self::interface_exists(context)? {
            return Ok(BackendState::default());
        }
        let mut addresses = Self::command(context, "ip");
        addresses.args(["-o", "address", "show", "dev", context.interface().as_str()]);
        let local_addresses = parse_addresses(&Self::checked_text(addresses)?)?;
        let (local_public_key, listen_port, peers) = inspect_wg(context)?;
        let owners: BTreeMap<IpNet, PublicKey> = peers
            .iter()
            .flat_map(|p| {
                p.allowed_prefixes
                    .iter()
                    .map(|n| (*n, p.public_key.clone()))
            })
            .collect();
        let mut routes = BTreeSet::new();
        for (family, default) in [("-4", "0.0.0.0/0"), ("-6", "::/0")] {
            let mut command = Self::command(context, "ip");
            command.args([
                "-o",
                family,
                "route",
                "show",
                "table",
                &context.route_table().to_string(),
                "dev",
                context.interface().as_str(),
            ]);
            routes.extend(parse_routes(
                &Self::checked_text(command)?,
                &owners,
                default,
                &local_addresses,
            )?);
        }
        Ok(BackendState {
            interface_configured: true,
            local_public_key,
            listen_port,
            local_addresses,
            peers,
            routes,
        })
    }
    fn configure_interface(
        &mut self,
        context: &OverlayContext,
        key: &PrivateKey,
        port: Option<u16>,
    ) -> io::Result<()> {
        let socket_namespace = Self::socket_namespace(context);
        let target_namespace = context.namespace();
        let target_exists = Self::interface_exists(context)?;
        if !target_exists {
            let interface = context.interface().as_str();
            if socket_namespace != target_namespace
                && Self::interface_exists_in(socket_namespace, interface)?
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
        let mut command = Self::command_in(configure_namespace, "wg");
        command.args([
            "set",
            context.interface().as_str(),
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
        child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("wg stdin unavailable"))?
            .write_all(key.expose_secret().as_bytes())?;
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(command_error(output));
        }
        if !target_exists && socket_namespace != target_namespace {
            let mut move_interface = Self::command_in(socket_namespace, "ip");
            let target = target_namespace.unwrap_or("1");
            move_interface.args([
                "link",
                "set",
                "dev",
                context.interface().as_str(),
                "netns",
                target,
            ]);
            Self::checked(move_interface)?;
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
        if let Some(v) = peer.persistent_keepalive {
            c.args(["persistent-keepalive", &v.to_string()]);
        }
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
            "replace",
            &route.prefix.to_string(),
            "dev",
            context.interface().as_str(),
            "table",
            &context.route_table().to_string(),
        ]);
        Self::checked(c)
    }
    fn remove_route(&mut self, context: &OverlayContext, route: &RouteState) -> io::Result<()> {
        let mut c = Self::command(context, "ip");
        c.args([
            "route",
            "del",
            &route.prefix.to_string(),
            "dev",
            context.interface().as_str(),
            "table",
            &context.route_table().to_string(),
        ]);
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
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty() && *v != "(none)")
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
fn parse_routes(
    text: &str,
    owners: &BTreeMap<IpNet, PublicKey>,
    default: &str,
    local_addresses: &BTreeSet<IpNet>,
) -> io::Result<BTreeSet<RouteState>> {
    let mut routes = BTreeSet::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let first = line
            .split_whitespace()
            .next()
            .ok_or_else(|| invalid("invalid route"))?;
        let prefix: IpNet = if first == "default" {
            default
                .parse()
                .map_err(|_| invalid("invalid default route"))?
        } else {
            first.parse::<IpNet>().or_else(|_| {
                let address = first
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| invalid("invalid route prefix"))?;
                IpNet::new(address, if address.is_ipv4() { 32 } else { 128 })
                    .map_err(|_| invalid("invalid host route"))
            })?
        };
        if local_addresses.contains(&prefix) {
            continue;
        }
        let peer = owners.get(&prefix).cloned().ok_or_else(|| {
            let authorized = owners
                .keys()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            invalid(&format!(
                "route `{line}` (prefix {prefix}) has no authorized peer owner; known prefixes: {authorized}"
            ))
        })?;
        routes.insert(RouteState { prefix, peer });
    }
    Ok(routes)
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
