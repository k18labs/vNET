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
    /// The interface exists and is administratively up.
    pub interface_configured: bool,
    pub local_public_key: Option<PublicKey>,
    pub listen_port: Option<u16>,
    pub local_addresses: BTreeSet<IpNet>,
    pub peers: BTreeSet<PeerState>,
    pub routes: BTreeSet<RouteState>,
    /// Destinations occupied by foreign or protected routes in this table.
    pub reserved_prefixes: BTreeSet<IpNet>,
    /// Tagged overlay routes left behind by an interrupted peer update.
    pub orphaned_prefixes: BTreeSet<IpNet>,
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
    fn remove_route(&mut self, context: &OverlayContext, prefix: IpNet) -> Result<(), Self::Error>;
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
            .flat_map(|peer| {
                peer.allowed_prefixes
                    .iter()
                    .map(|prefix| (*prefix, peer.public_key.clone()))
            })
            .collect();
        for (family, default) in [("-4", "0.0.0.0/0"), ("-6", "::/0")] {
            let mut command = Self::command(context, "ip");
            // A fresh namespace may have no routes in the selected family/table.
            // Dumping existing tables also works before the WireGuard device exists.
            command.args(["-N", "-d", "-j", family, "route", "show", "table", "all"]);
            inspect_routes(
                &Self::checked_text(command)?,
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
            "dev",
            context.interface().as_str(),
            "table",
            &context.route_table().to_string(),
        ]);
        Self::checked(c)
    }
    fn remove_route(&mut self, context: &OverlayContext, prefix: IpNet) -> io::Result<()> {
        let mut c = Self::command(context, "ip");
        c.args([
            "route",
            "del",
            &prefix.to_string(),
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

fn inspect_routes(
    text: &str,
    context: &OverlayContext,
    default: &str,
    owners: &BTreeMap<IpNet, PublicKey>,
    state: &mut BackendState,
) -> io::Result<()> {
    let rows: Vec<serde_json::Value> = serde_json::from_str(text).map_err(io::Error::other)?;
    for row in rows {
        let table = row["table"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok())
            .or_else(|| row["table"].as_u64().and_then(|n| u32::try_from(n).ok()))
            .ok_or_else(|| invalid("invalid route table identifier"))?;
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
        let protocol = row["protocol"].as_str();
        let on_device = row["dev"].as_str() == Some(context.interface().as_str());
        if on_device
            && protocol == Some("2")
            && state.local_addresses.iter().any(|a| a.trunc() == prefix)
        {
            continue;
        }
        // Both the legacy and tagged commands install plain unicast routes with
        // the kernel default metric. Preserve routes with other attributes.
        let default_metric = match prefix {
            IpNet::V4(_) => row.get("metric").is_none() || row["metric"].as_u64() == Some(0),
            IpNet::V6(_) => row["metric"].as_u64() == Some(1024),
        };
        let direct = on_device
            && default_metric
            && row["type"].as_str() == Some("1")
            && ["gateway", "via", "nexthops", "nhid", "encap", "from"]
                .iter()
                .all(|key| row.get(*key).is_none());
        if direct && (protocol == Some(OVERLAY_ROUTE_PROTOCOL) || protocol == Some("3")) {
            if let Some(peer) = owners.get(&prefix) {
                state.routes.insert(RouteState {
                    prefix,
                    peer: peer.clone(),
                });
            } else if protocol == Some(OVERLAY_ROUTE_PROTOCOL) {
                state.orphaned_prefixes.insert(prefix);
            } else {
                state.unclaimed_legacy_prefixes.insert(prefix);
            }
        } else {
            state.reserved_prefixes.insert(prefix);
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
