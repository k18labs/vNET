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
    pub mtu: Option<u32>,
    pub local_addresses: BTreeSet<IpNet>,
    pub peers: BTreeSet<PeerState>,
    /// Latest successful WireGuard handshake timestamp by peer, in Unix seconds.
    /// A missing handshake is represented by `None` and is distinct from a
    /// missing peer configuration.
    pub latest_handshakes: BTreeMap<PublicKey, Option<u64>>,
    /// Managed direct routes, including tagged routes whose peer has disappeared.
    pub routes: BTreeSet<ObservedRoute>,
    /// Destinations occupied by foreign or protected routes in this table.
    pub reserved_prefixes: BTreeSet<IpNet>,
    /// Foreign destinations affected by address assignment in the main or local table.
    pub address_reservations: BTreeSet<IpNet>,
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
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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

    pub(super) fn legacy(&self) -> bool {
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
    fn underlay_mtu(
        &mut self,
        context: &OverlayContext,
        endpoint: SocketAddr,
    ) -> Result<Option<u32>, Self::Error>;
    /// Persist inspected legacy route identities before withdrawing their peer.
    /// Future inspections must verify each exact row and retire absent claims.
    fn retain_legacy_routes(
        &mut self,
        context: &OverlayContext,
        routes: &BTreeSet<ObservedRoute>,
    ) -> Result<(), Self::Error>;
    fn configure_interface(
        &mut self,
        context: &OverlayContext,
        key: &PrivateKey,
        port: Option<u16>,
        mtu: u32,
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
            let mut command = vnet_dataplane::network_command("ip");
            command.args(["netns", "exec", namespace, program]);
            command
        } else {
            vnet_dataplane::network_command(program)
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
    fn delete_link(
        context: &OverlayContext,
        namespace: Option<&str>,
        interface: &str,
    ) -> io::Result<()> {
        let mut del = Self::command_in(namespace, "ip");
        del.args(["link", "del", "dev", interface]);
        ownership::run_mutation(context, del)
    }

    /// Remove only a recorded interface created for this membership, including
    /// when the caller supplies a different interface name on revocation.
    pub fn retire_member(&mut self, context: &OverlayContext) -> io::Result<()> {
        let mut target = context.clone();
        if let Some(record) = ownership::read(context)? {
            let intent = ownership::intent(&record)?;
            if record["target"] != ownership::namespace_id(context.namespace())? {
                return if intent.is_some() {
                    Err(invalid("WireGuard creation intent scope mismatch"))
                } else {
                    Ok(())
                };
            }
            if record["owner"] != serde_json::json!(context.owner().map(ToString::to_string)) {
                return Err(invalid("interface ownership belongs to another identity"));
            }
            target.set_interface(
                InterfaceName::new(
                    record["interface"]
                        .as_str()
                        .ok_or_else(|| invalid("invalid interface ownership record"))?,
                )
                .map_err(|_| invalid("invalid interface ownership record"))?,
            );
            if let Some(intent) = intent {
                return intent.retire(&target);
            }
        }
        if Self::interface_is_up(target.namespace(), target.interface().as_str())?.is_some() {
            ownership::verify_link(&target)?;
            Self::delete_link(&target, target.namespace(), target.interface().as_str())?;
        }
        Ok(())
    }

    /// Check for a receipt-owned interface that `retire_member` would remove.
    /// An unreceipted interface with the configured name is rejected, and a
    /// receipt for another namespace or membership does not confer ownership.
    pub fn member_present(&mut self, context: &OverlayContext) -> io::Result<bool> {
        ownership::verify_root(context)?;
        let Some(record) = ownership::read(context)? else {
            if Self::interface_is_up(context.namespace(), context.interface().as_str())?.is_some() {
                ownership::verify_link(context)?;
            }
            return Ok(false);
        };
        let intent = ownership::intent(&record)?;
        if record["target"] != ownership::namespace_id(context.namespace())? {
            return if intent.is_some() {
                Err(invalid("WireGuard creation intent scope mismatch"))
            } else {
                Ok(false)
            };
        }
        if record["owner"] != serde_json::json!(context.owner().map(ToString::to_string)) {
            return Err(invalid("interface ownership belongs to another identity"));
        }
        let interface = record["interface"]
            .as_str()
            .ok_or_else(|| invalid("invalid interface ownership record"))?;
        let mut target = context.clone();
        target.set_interface(
            InterfaceName::new(interface)
                .map_err(|_| invalid("invalid interface ownership record"))?,
        );
        if let Some(intent) = intent {
            return Ok(intent.locate(&target)? != ownership::Location::Missing);
        }
        if Self::interface_is_up(target.namespace(), target.interface().as_str())?.is_some() {
            ownership::verify_link(&target)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn set_key_and_port(
        context: &OverlayContext,
        key: &PrivateKey,
        port: Option<u16>,
    ) -> io::Result<()> {
        let mut command = Self::command(context, "wg");
        command.args([
            "set",
            context.interface().as_str(),
            "private-key",
            "/dev/stdin",
            "listen-port",
            &port.unwrap_or(0).to_string(),
        ]);
        // wg set consumes its key on stdin and produces no stdout. Its stdout
        // inherits the read-only journal descriptor: it holds the lock through
        // exec and cannot write any bytes to the journal.
        command
            .stdin(Stdio::piped())
            .stdout(ownership::mutation_guard(context)?)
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
    fn interface_mtu(namespace: Option<&str>, interface: &str) -> io::Result<Option<u32>> {
        let mut command = Self::command_in(namespace, "ip");
        command.args(["-o", "link", "show", "dev", interface]);
        let output = Self::output(command)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("does not exist") || stderr.contains("Cannot find device") {
                return Ok(None);
            }
            return Err(command_error(output));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let fields: Vec<_> = stdout.split_whitespace().collect();
        let mtu = fields
            .windows(2)
            .find(|pair| pair[0] == "mtu")
            .and_then(|pair| pair[1].parse::<u32>().ok())
            .ok_or_else(|| invalid("invalid interface MTU"))?;
        Ok(Some(mtu))
    }
}
impl Backend for LinuxBackend {
    type Error = io::Error;
    fn underlay_mtu(
        &mut self,
        context: &OverlayContext,
        endpoint: SocketAddr,
    ) -> io::Result<Option<u32>> {
        let namespace = Self::socket_namespace(context);
        let mut route = Self::command_in(namespace, "ip");
        route.args(["-j", "route", "get", &endpoint.ip().to_string()]);
        let output = Self::output(route)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("Network is unreachable") || stderr.contains("unreachable") {
                return Ok(None);
            }
            return Err(command_error(output));
        }
        let routes: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| invalid("invalid route lookup response"))?;
        let Some(route) = routes.as_array().and_then(|routes| routes.first()) else {
            return Ok(None);
        };
        let mtu = route
            .get("mtu")
            .or_else(|| {
                route
                    .get("metrics")
                    .and_then(|metrics| metrics.get(0))
                    .and_then(|metrics| metrics.get("mtu"))
            })
            .and_then(serde_json::Value::as_u64);
        if let Some(mtu) = mtu {
            return u32::try_from(mtu)
                .map(Some)
                .map_err(|_| invalid("invalid route MTU"));
        }
        let Some(device) = route.get("dev").and_then(serde_json::Value::as_str) else {
            return Ok(None);
        };
        Self::interface_mtu(namespace, device)
    }
    fn inspect(&mut self, context: &OverlayContext) -> io::Result<BackendState> {
        ownership::verify_root(context)?;
        let mut state = BackendState::default();
        let mut receipt = None;
        // An interrupted creation has no configured state. Validate its live
        // identity here, leaving the move and receipt publication to configure.
        let pending = ownership::read(context)?
            .as_ref()
            .map(ownership::intent)
            .transpose()?
            .flatten();
        if let Some(intent) = pending {
            intent.locate(context)?;
        } else if let Some(up) =
            Self::interface_is_up(context.namespace(), context.interface().as_str())?
        {
            receipt = Some(ownership::verify(context)?);
            let mut addresses = Self::command(context, "ip");
            addresses.args(["-o", "address", "show", "dev", context.interface().as_str()]);
            state.interface_configured = up;
            state.mtu = Self::interface_mtu(context.namespace(), context.interface().as_str())?;
            state.local_addresses = parse_addresses(&Self::checked_text(addresses)?)?;
            let wireguard = inspect_wg(context)?;
            state.local_public_key = wireguard.local_public_key;
            state.listen_port = wireguard.listen_port;
            state.peers = wireguard.peers;
            state.latest_handshakes = wireguard.latest_handshakes;
        }
        let owners = state
            .peers
            .iter()
            .flat_map(|peer| peer.allowed_prefixes.iter().copied())
            .collect();
        let empty = BTreeSet::new();
        let pending = receipt.as_ref().map_or(&empty, |r| &r.pending);
        for (family, default) in [("-4", "0.0.0.0/0"), ("-6", "::/0")] {
            inspect_routes(
                &route_dump(context, family, None)?,
                context,
                default,
                &owners,
                pending,
                &mut state,
            )?;
        }
        if let Some(receipt) = receipt {
            // Both families have been inspected. A changed row cannot confer
            // ownership on a later reappearance of the former identity.
            let remaining = receipt
                .pending
                .intersection(&state.routes)
                .cloned()
                .collect();
            receipt.store_pending(context, remaining)?;
        }
        Ok(state)
    }
    fn retain_legacy_routes(
        &mut self,
        context: &OverlayContext,
        routes: &BTreeSet<ObservedRoute>,
    ) -> io::Result<()> {
        let fresh = self.inspect(context)?;
        let receipt = ownership::verify(context)?;
        if routes
            .iter()
            .any(|r| !r.legacy() || !fresh.routes.contains(r))
        {
            return Err(invalid(
                "legacy route changed before its cleanup claim was recorded",
            ));
        }
        let pending = receipt.pending.union(routes).cloned().collect();
        receipt.store_pending(context, pending)
    }
    fn configure_interface(
        &mut self,
        context: &OverlayContext,
        key: &PrivateKey,
        port: Option<u16>,
        mtu: u32,
    ) -> io::Result<()> {
        let record = ownership::read(context)?;
        let mut pending = record
            .as_ref()
            .map(ownership::intent)
            .transpose()?
            .flatten();
        if let Some(intent) = &pending
            && intent.locate(context)? == ownership::Location::Missing
        {
            ownership::clear(context)?;
            pending = None;
        }
        let interface = context.interface().as_str();
        let mut created = false;
        if pending.is_none() && Self::interface_is_up(context.namespace(), interface)?.is_none() {
            ownership::check_other_interface(context)?;
            let socket = Self::socket_namespace(context);
            if socket != context.namespace() && Self::interface_is_up(socket, interface)?.is_some()
            {
                let namespace = socket.unwrap_or("root");
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("interface {interface} already exists in the {namespace} namespace"),
                ));
            }
            let intent = ownership::CreationIntent::new(context)?;
            intent.create(context)?;
            pending = Some(intent);
            created = true;
        }
        let setup = (|| {
            if let Some(intent) = &pending {
                intent.finish(context)?;
            }
            ownership::verify(context)?;
            Self::set_key_and_port(context, key, port)
        })();
        if let Err(error) = setup {
            // Preserve synchronous rollback only for the device we just added.
            // Retirement re-reads the durable intent or receipt and verifies
            // the live device before deleting it.
            if created
                && let Some(intent) = pending
                && let Err(cleanup) = intent.rollback(context)
            {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{error}; verified rollback failed: {cleanup}"),
                ));
            }
            return Err(error);
        }
        let mut up = Self::command(context, "ip");
        up.args([
            "link",
            "set",
            "dev",
            context.interface().as_str(),
            "mtu",
            &mtu.to_string(),
            "up",
        ]);
        ownership::run_mutation(context, up)?;
        // A tunnel created after the router namespace enables global IPv6
        // forwarding inherits `conf.default.forwarding`, which may be off.
        // Set forwarding only on this managed tunnel so routed IPv6 traffic
        // can cross it without changing host-wide or namespace-wide defaults.
        if context.namespace().is_some() {
            let mut forwarding = Self::command(context, "sysctl");
            forwarding.args([
                "-q",
                "-w",
                &format!(
                    "net.ipv6.conf.{}.forwarding=1",
                    context.interface().as_str()
                ),
            ]);
            ownership::run_mutation(context, forwarding)?;
        }
        Ok(())
    }
    fn upsert_address(&mut self, context: &OverlayContext, address: IpNet) -> io::Result<()> {
        ownership::verify(context)?;
        let mut c = Self::command(context, "ip");
        c.args([
            "address",
            "replace",
            &address.to_string(),
            "dev",
            context.interface().as_str(),
        ]);
        ownership::run_mutation(context, c)
    }
    fn remove_address(&mut self, context: &OverlayContext, address: IpNet) -> io::Result<()> {
        ownership::verify(context)?;
        let mut c = Self::command(context, "ip");
        c.args([
            "address",
            "del",
            &address.to_string(),
            "dev",
            context.interface().as_str(),
        ]);
        ownership::run_mutation(context, c)
    }
    fn upsert_peer(&mut self, context: &OverlayContext, peer: &PeerState) -> io::Result<()> {
        ownership::verify(context)?;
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
        ownership::run_mutation(context, c)
    }
    fn remove_peer(&mut self, context: &OverlayContext, key: &PublicKey) -> io::Result<()> {
        ownership::verify(context)?;
        let mut c = Self::command(context, "wg");
        c.args([
            "set",
            context.interface().as_str(),
            "peer",
            key.as_str(),
            "remove",
        ]);
        ownership::run_mutation(context, c)
    }
    fn upsert_route(&mut self, context: &OverlayContext, route: &RouteState) -> io::Result<()> {
        ownership::verify(context)?;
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
        ownership::run_mutation(context, c).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "route {} in table {} on {}: {error}",
                    route.prefix,
                    context.route_table(),
                    context.interface().as_str()
                ),
            )
        })
    }
    fn remove_route(&mut self, context: &OverlayContext, route: &ObservedRoute) -> io::Result<()> {
        let receipt = ownership::verify(context)?;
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
        let owners = if route.legacy() && !receipt.pending.contains(route) {
            inspect_wg(context)?
                .peers
                .into_iter()
                .flat_map(|p| p.allowed_prefixes)
                .collect()
        } else {
            BTreeSet::new()
        };
        inspect_routes(
            &route_dump(context, family, Some(route.prefix))?,
            context,
            default,
            &owners,
            &receipt.pending,
            &mut fresh,
        )?;
        if !fresh.routes.contains(route) {
            receipt.forget_route(context, route)?;
            return Err(io::Error::other(format!(
                "absent or changed route {}",
                route.prefix
            )));
        }
        if fresh.ambiguous_routes.contains(route) {
            return Err(io::Error::other(format!(
                "ambiguous route {}",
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
        ownership::run_mutation(context, c)?;
        receipt.forget_route(context, route)
    }
}

mod ownership;

struct WireGuardInspection {
    local_public_key: Option<PublicKey>,
    listen_port: Option<u16>,
    peers: BTreeSet<PeerState>,
    latest_handshakes: BTreeMap<PublicKey, Option<u64>>,
}

fn inspect_wg(context: &OverlayContext) -> io::Result<WireGuardInspection> {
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
    let handshakes = parse_peer_values(&query(context, "latest-handshakes")?);
    let mut peers = BTreeSet::new();
    let mut latest_handshakes = BTreeMap::new();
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
        let latest_handshake = handshakes
            .get(line)
            .map(|value| {
                value
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid wg latest handshake timestamp"))
            })
            .transpose()?
            .filter(|timestamp| *timestamp != 0);
        latest_handshakes.insert(key.clone(), latest_handshake);
        peers.insert(PeerState {
            public_key: key,
            endpoint,
            allowed_prefixes,
            persistent_keepalive: keepalive,
        });
    }
    Ok(WireGuardInspection {
        local_public_key,
        listen_port: (raw_port != 0).then_some(raw_port),
        peers,
        latest_handshakes,
    })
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

fn local_address_route(
    route: &ObservedRoute,
    row: &serde_json::Value,
    addresses: &BTreeSet<IpNet>,
) -> bool {
    if route.protocol != "2" || route.metric.unwrap_or(0) != 0 || !plain_attributes(row, true) {
        return false;
    }
    addresses.iter().any(|address| {
        let host = IpNet::from(address.addr()) == route.prefix;
        match (address, route.prefix) {
            (IpNet::V6(_), IpNet::V6(_)) => {
                host && matches!(route.route_type.as_str(), "local" | "2")
                    && matches!(route.scope.as_deref(), None | Some("global"))
            }
            (IpNet::V4(a), IpNet::V4(p)) => {
                let src = row["prefsrc"]
                    .as_str()
                    .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
                // Linux uses the primary address as prefsrc for same-subnet secondaries.
                let primary = src.is_some_and(|ip| {
                    addresses.iter().any(|address|
                    matches!(address,IpNet::V4(v) if v.addr()==ip && v.trunc()==a.trunc()))
                });
                primary
                    && match (route.route_type.as_str(), route.scope.as_deref()) {
                        ("local" | "2", Some("254" | "host")) => host,
                        ("broadcast" | "3", Some("link")) => {
                            p.prefix_len() == 32
                                && (a.network() == p.addr() || a.broadcast() == p.addr())
                        }
                        _ => false,
                    }
            }
            _ => false,
        }
    })
}

pub(super) fn inspect_routes(
    text: &str,
    context: &OverlayContext,
    default: &str,
    owners: &BTreeSet<IpNet>,
    pending: &BTreeSet<ObservedRoute>,
    state: &mut BackendState,
) -> io::Result<()> {
    let rows: Vec<serde_json::Value> = serde_json::from_str(text).map_err(io::Error::other)?;
    // Table and device are scoped below. Keep duplicate rows, including routes
    // with forwarding attributes absent from the deletion command.
    let mut metrics_by_destination = BTreeMap::<(IpNet, String), Vec<u32>>::new();
    let mut legacy_v4_candidates = BTreeMap::<IpNet, usize>::new();
    let mut unknown_v6_protocol = BTreeSet::new();
    for row in rows {
        let table = match route_label(&row, "table")?.as_deref() {
            None | Some("main") => 254,
            Some("local") => 255,
            Some("default") => 253,
            Some(value) => value
                .parse()
                .map_err(|_| invalid("invalid route table identifier"))?,
        };
        if table != context.route_table() && table != 254 && table != 255 {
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
        let device_route = on_device.then(|| ObservedRoute {
            prefix,
            table,
            device: context.interface().clone(),
            protocol: protocol.clone(),
            metric,
            route_type: route_type.clone(),
            scope: scope.clone(),
        });
        if table == 255
            && device_route
                .as_ref()
                .is_some_and(|r| local_address_route(r, &row, &state.local_addresses))
        {
            continue;
        }
        if table != context.route_table() {
            let own_connected = table == 254
                && device_route.as_ref().is_some_and(|r| {
                    r.direct_unicast()
                        && plain_attributes(&row, true)
                        && connected_route(r, &row, &state.local_addresses)
                });
            if !own_connected && (prefix.prefix_len() != 0 || route_type != "unicast") {
                state.address_reservations.insert(prefix);
            }
            continue;
        }
        let hops = row["nexthops"].as_array();
        let dev = context.interface().as_str();
        let object = row.get("nhid").is_some();
        let on_v4_device = on_device
            || hops
                .and_then(|h| h.first())
                .is_some_and(|hop| hop["dev"] == dev);
        // Legacy IPv4 routes use a wildcard metric. Reject competing boot
        // routes on the device even when the exact tagged-route filters differ.
        if !ipv6 && protocol == "3" && on_v4_device {
            *legacy_v4_candidates.entry(prefix).or_default() += 1;
        }
        // ip6_route_del tests each sibling protocol. A multipath dump reports only
        // the first protocol. Nexthop objects bypass the output-device check.
        let source_default = ["from", "src"].iter().all(|field| {
            row.get(field)
                .is_none_or(|value| matches!(value.as_str(), Some("all" | "::/0" | "0/0")))
        });
        let matches_device = if ipv6 {
            source_default
                && (object
                    || on_device
                    || hops.is_some_and(|h| h.iter().any(|hop| hop["dev"] == dev)))
        } else {
            // fib_nh_match rejects objects with oif and checks the first inline hop.
            let zero_tos = ["tos", "dscp"].iter().all(|key| {
                row.get(key).is_none_or(|v| {
                    v.as_u64() == Some(0) || matches!(v.as_str(), Some("0" | "0x00" | "0x0"))
                })
            });
            !object && zero_tos && on_v4_device
        };
        let matches_type_and_scope = ipv6
            || protocol == "3"
            || (route_type == "unicast" && scope.as_deref() == Some("link"));
        if matches_device && matches_type_and_scope {
            if ipv6 && !object && hops.is_some() {
                unknown_v6_protocol.insert((prefix, metric));
            } else {
                metrics_by_destination
                    .entry((prefix, protocol.clone()))
                    .or_default()
                    .push(metric.unwrap_or(0));
            }
        }
        if let Some(route) = device_route
            && route.direct_unicast()
            && plain_attributes(&row, route.protocol == "2")
        {
            if connected_route(&route, &row, &state.local_addresses) {
                state.connected_prefixes.insert(prefix);
                continue;
            }
            if route.tagged()
                || (route.legacy() && (owners.contains(&prefix) || pending.contains(&route)))
            {
                state.routes.insert(route);
                continue;
            }
            if route.legacy() {
                state.unclaimed_legacy_prefixes.insert(prefix);
                continue;
            }
        }
        if prefix.prefix_len() == 0 && route_type == "unicast" {
            state.unicast_defaults.insert(prefix);
        } else {
            state.reserved_prefixes.insert(prefix);
        }
    }
    for route in &state.routes {
        let ambiguous = if route.wildcard_metric() {
            legacy_v4_candidates
                .get(&route.prefix)
                .is_some_and(|count| *count > 1)
        } else {
            metrics_by_destination
                .get(&(route.prefix, route.protocol.clone()))
                .is_some_and(|metrics| {
                    metrics
                        .iter()
                        .filter(|metric| Some(**metric) == route.metric)
                        .take(2)
                        .count()
                        == 2
                        || unknown_v6_protocol.contains(&(route.prefix, route.metric))
                })
        };
        if ambiguous {
            state.ambiguous_routes.insert(route.clone());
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
