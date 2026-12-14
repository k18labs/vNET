//! A dedicated host bridge carries untagged frames only between its two ports.
//! The bridge itself has no VLAN membership, so it cannot deliver guest frames
//! to the host IP stack. All routed traffic enters the network's router veth.
//! Hosts using bridge netfilter must permit traffic between the TAP and its
//! veth port in their host firewall. vNET leaves that policy under host control.
//! Reconciliation leaves a verified existing TAP queue with its guest. Removal
//! requires an unoccupied queue before any owned links can be deleted.
use super::*;
use serde_json::{Value, json};
use std::io::Read;

fn invalid(detail: impl Into<String>) -> DataplaneError {
    DataplaneError::InvalidEndpoint(detail.into())
}

pub(super) fn identity(endpoint: &Endpoint) -> Result<(&str, &str), DataplaneError> {
    fn hex_groups(value: &str, sep: char, widths: &[usize]) -> bool {
        let mut groups = value.split(sep);
        widths.iter().all(|width| {
            groups
                .next()
                .is_some_and(|g| g.len() == *width && g.bytes().all(|b| b.is_ascii_hexdigit()))
        }) && groups.next().is_none()
    }
    let mac = endpoint
        .mac
        .as_deref()
        .filter(|m| hex_groups(m, ':', &[2; 6]));
    let uuid = endpoint
        .domain_uuid
        .as_deref()
        .filter(|u| hex_groups(u, '-', &[8, 4, 4, 4, 12]));
    if endpoint.attachment != EndpointAttachment::VmTap || endpoint.id.is_empty() {
        return Err(invalid("VM TAP endpoint identity required"));
    }
    mac.zip(uuid)
        .ok_or_else(|| invalid("invalid VM MAC or domain UUID"))
}

fn inventory(program: &str, args: &[&str]) -> Result<Vec<Value>, DataplaneError> {
    serde_json::from_slice(&checked(program, args)?.stdout)
        .map_err(|error| invalid(format!("invalid {program} inventory: {error}")))
}

struct Path {
    tap: String,
    bridge: String,
    host: String,
    rif: String,
    router: String,
    owner: String,
}

impl Path {
    fn new(ep: &Endpoint) -> Result<Self, DataplaneError> {
        let (mac, uuid) = identity(ep)?;
        let key = hash(&[&ep.network, &ep.id, uuid, mac]);
        let short = key & 0xffff_ffff_ffff;
        Ok(Self {
            tap: format!("vt{short:012x}"),
            bridge: format!("vb{short:012x}"),
            host: format!("vh{short:012x}"),
            rif: router_if(ep),
            router: router_namespace_name(&ep.network),
            owner: format!("vnet-vm:{}:{key:016x}", ep.id),
        })
    }

    fn inspect(&self) -> Result<Links, DataplaneError> {
        let host = inventory("ip", &["-j", "-d", "link", "show"])?;
        let router = if namespace_names()?.contains(&self.router) {
            inventory("ip", &["-j", "-d", "-n", &self.router, "link", "show"])?
        } else {
            vec![]
        };
        let get = |links: &[Value],
                   name: &str,
                   kind: &str,
                   port: bool|
         -> Result<Option<Value>, DataplaneError> {
            let Some(link) = links.iter().find(|l| l["ifname"] == name) else {
                return Ok(None);
            };
            if link["ifalias"] != self.owner
                || link["linkinfo"]["info_kind"] != kind
                || !(link["master"].is_null() || port && link["master"] == self.bridge)
            {
                return Err(invalid(format!(
                    "unexpected ownership, type or master on {name}"
                )));
            }
            Ok(Some(link.clone()))
        };
        let tap = get(&host, &self.tap, "tun", true)?;
        if let Some(link) = &tap {
            let data = &link["linkinfo"]["info_data"];
            if data["type"] != "tap" || data["persist"] != true || data["multi_queue"] != false {
                return Err(invalid(format!("unexpected TAP mode on {}", self.tap)));
            }
        }
        let bridge = get(&host, &self.bridge, "bridge", false)?;
        if host.iter().any(|l| {
            l["master"] == self.bridge && l["ifname"] != self.tap && l["ifname"] != self.host
        }) {
            return Err(invalid(format!("unexpected port on {}", self.bridge)));
        }
        if let Some(link) = &bridge {
            let data = &link["linkinfo"]["info_data"];
            if data["vlan_filtering"] != 1
                || data["vlan_default_pvid"] != 0
                || !inventory("bridge", &["-j", "vlan", "show", "dev", &self.bridge])?.is_empty()
            {
                return Err(invalid(format!(
                    "unexpected local VLAN membership on {}",
                    self.bridge
                )));
            }
        }
        let peer = get(&host, &self.host, "veth", true)?;
        let rif = get(&router, &self.rif, "veth", false)?;
        match (&peer, &rif) {
            (Some(h), Some(r)) => {
                let nsids = inventory("ip", &["-j", "netns", "list-id"])?;
                if h["link_index"].as_u64().is_none()
                    || r["link_index"].as_u64().is_none()
                    || h["link_index"] != r["ifindex"]
                    || r["link_index"] != h["ifindex"]
                    || !nsids.iter().any(|n| {
                        n["name"] == self.router
                            && n["nsid"].is_u64()
                            && n["nsid"] == h["link_netnsid"]
                    })
                {
                    return Err(invalid("VM veth peer or network namespace mismatch"));
                }
            }
            (None, None) => (),
            _ => return Err(invalid("VM veth pair is incomplete or has moved")),
        }
        Ok(Links {
            tap,
            bridge,
            peer,
            rif,
        })
    }
}

struct Links {
    tap: Option<Value>,
    bridge: Option<Value>,
    peer: Option<Value>,
    rif: Option<Value>,
}

fn port_vlan(port: &str) -> Result<bool, DataplaneError> {
    let rows = inventory("bridge", &["-j", "vlan", "show", "dev", port])?;
    if rows.is_empty() {
        return Ok(false);
    }
    let expected = serde_json::json!([{"vlan":1,"flags":["PVID","Egress Untagged"]}]);
    if rows.len() == 1 && rows[0]["vlans"] == expected {
        Ok(true)
    } else {
        Err(invalid(format!("unexpected VLAN configuration on {port}")))
    }
}

/// Adopt a bridge left between setting its owner alias and renaming it to its
/// deterministic endpoint name. Unaliased staging bridges are deliberately
/// ignored: a crash can leave one, but vNET cannot prove it owns that link.
fn recover_staged_bridge(path: &Path, links: &[Value]) -> Result<bool, DataplaneError> {
    let mut candidates = links.iter().filter(|link| {
        link["ifname"]
            .as_str()
            .is_some_and(|name| name.starts_with("vbs"))
            && link["ifalias"] == path.owner
            && link["linkinfo"]["info_kind"] == "bridge"
    });
    let Some(staged) = candidates.next() else {
        return Ok(false);
    };
    if candidates.next().is_some() {
        return Err(invalid("multiple owned staged VM bridges"));
    }
    let name = staged["ifname"]
        .as_str()
        .ok_or_else(|| invalid("staged VM bridge has no name"))?;
    let data = &staged["linkinfo"]["info_data"];
    if data["vlan_filtering"] != 1
        || data["vlan_default_pvid"] != 0
        || staged.get("master").is_some_and(|master| !master.is_null())
        || links.iter().any(|link| link["master"] == name)
        || !inventory("bridge", &["-j", "vlan", "show", "dev", name])?.is_empty()
    {
        return Err(invalid("unexpected configuration on staged VM bridge"));
    }
    checked("ip", &["link", "set", "dev", name, "name", &path.bridge])?;
    Ok(true)
}

fn create_owned_bridge(path: &Path, links: &[Value]) -> Result<(), DataplaneError> {
    if recover_staged_bridge(path, links)? {
        return Ok(());
    }
    let mut random = [0u8; 6];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|error| invalid(format!("generate staged VM bridge name: {error}")))?;
    let staged = format!(
        "vbs{}",
        random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    checked(
        "ip",
        &[
            "link",
            "add",
            &staged,
            "type",
            "bridge",
            "vlan_filtering",
            "1",
            "vlan_default_pvid",
            "0",
        ],
    )?;
    checked("ip", &["link", "set", "dev", &staged, "alias", &path.owner])?;
    checked("ip", &["link", "set", "dev", &staged, "name", &path.bridge])?;
    Ok(())
}

fn open_tap_queue(name: &str, extra_flags: i32) -> Result<fs::File, DataplaneError> {
    use std::os::unix::fs::OpenOptionsExt;
    let queue = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/net/tun")
        .map_err(|error| invalid(format!("open TAP device: {error}")))?;
    // SAFETY: the Linux ifreq ABI accepts a zeroed request with a terminated
    // IFNAMSIZ name and flags. All names here are derived, shorter than IFNAMSIZ.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    req.ifr_ifru.ifru_flags =
        (libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR | extra_flags) as _;
    if unsafe { libc::ioctl(queue.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
        return Err(invalid(format!(
            "open TAP queue {name}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(queue)
}

/// Create a transient TAP. It disappears if setup fails before persistence is
/// enabled, including a crash before the ownership alias is set.
fn create_owned_tap(name: &str, owner: &str) -> Result<(), DataplaneError> {
    let queue = open_tap_queue(name, libc::IFF_TUN_EXCL)?;
    checked("ip", &["link", "set", name, "alias", owner])?;
    // SAFETY: TUNSETPERSIST takes an integer on an open tun/tap queue.
    if unsafe { libc::ioctl(queue.as_raw_fd(), libc::TUNSETPERSIST, 1) } < 0 {
        return Err(invalid(format!(
            "persist TAP {name}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

// The inet prerouting hook checks routed IPv4/IPv6. ARP and other
// EtherTypes need the earlier ingress hook on the actual veth device.
fn ethernet_rules(ep: &Endpoint) -> Result<Vec<Value>, DataplaneError> {
    let matches = |protocol: &str, field: &str, right: Value| json!({"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":field}},"right":right}});
    let accept = json!({"accept":null});
    let mut rules = vec![json!([
        matches("ether", "type", json!({"set":["ip","ip6"]})),
        accept
    ])];
    if ep.address.is_ipv4() {
        let mac = json!(identity(ep)?.0.to_ascii_lowercase());
        let ether = matches("ether", "saddr", mac.clone());
        let arp = matches("arp", "saddr ether", mac);
        let address = json!(ep.address);
        rules.push(json!([
            ether,
            arp,
            matches("arp", "saddr ip", address.clone()),
            accept
        ]));
        // RFC 5227 permits a zero sender address only while probing this IP.
        rules.push(json!([
            ether,
            matches("arp", "operation", json!("request")),
            arp,
            matches("arp", "saddr ip", json!("0.0.0.0")),
            matches("arp", "daddr ip", address),
            accept
        ]));
    }
    Ok(rules)
}

fn ethernet_chain(path: &Path) -> Value {
    json!({"family":"netdev","table":format!("vnet_{}",path.tap),"name":"ingress","type":"filter","hook":"ingress","dev":path.rif,"prio":0,"policy":"drop"})
}

fn install_ethernet_guard(path: &Path, ep: &Endpoint) -> Result<(), DataplaneError> {
    let chain = ethernet_chain(path);
    let table = json!({"family":"netdev","name":chain["table"]});
    let mut commands = vec![
        json!({"add":{"table":table}}),
        json!({"delete":{"table":table}}),
        json!({"add":{"table":table}}),
        json!({"add":{"chain":chain}}),
    ];
    for expr in ethernet_rules(ep)? {
        commands.push(json!({"add":{"rule":{"family":"netdev","table":chain["table"],"chain":"ingress","expr":expr}}}));
    }
    checked_stdin(
        "ip",
        &["netns", "exec", &path.router, "nft", "-j", "-f", "-"],
        &json!({"nftables":commands}).to_string(),
    )?;
    Ok(())
}

fn ingress_device_header(listing: &[u8], table: &str, device: &str) -> bool {
    let Ok(text) = std::str::from_utf8(listing) else {
        return false;
    };
    let mut lines = text.lines().map(str::trim);
    lines.next() == Some(format!("table netdev {table} {{").as_str())
        && lines.next() == Some("chain ingress {")
        && lines.next()
            == Some(
                format!("type filter hook ingress device \"{device}\" priority 0; policy drop;")
                    .as_str(),
            )
}

fn ethernet_guard_ready(path: &Path, ep: &Endpoint) -> Result<bool, DataplaneError> {
    let bytes = checked(
        "ip",
        &[
            "netns",
            "exec",
            &path.router,
            "nft",
            "-j",
            "-s",
            "list",
            "ruleset",
        ],
    )?;
    let ruleset: Value = serde_json::from_slice(&bytes.stdout)
        .map_err(|e| invalid(format!("invalid VM firewall inventory: {e}")))?;
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| invalid("missing nftables inventory"))?;
    let expected = ethernet_chain(path);
    let mut selected = false;
    let mut rules = vec![];
    for entry in entries {
        if let Some(chain) = entry.get("chain")
            && chain["family"] == "netdev"
            && chain["table"] == expected["table"]
            && chain["name"] == "ingress"
        {
            selected = expected
                .as_object()
                .expect("chain is an object")
                .iter()
                .all(|(key, v)| key == "dev" || chain.get(key) == Some(v));
            if selected {
                selected = if let Some(device) = chain.get("dev") {
                    device == &expected["dev"]
                } else {
                    // nft 1.0.9 omits the bound device from its JSON output.
                    // Its numeric text listing still reports the kernel binding.
                    let table = format!("vnet_{}", path.tap);
                    let listing = checked(
                        "ip",
                        &[
                            "netns",
                            "exec",
                            &path.router,
                            "nft",
                            "-n",
                            "-s",
                            "list",
                            "chain",
                            "netdev",
                            &table,
                            "ingress",
                        ],
                    )?;
                    ingress_device_header(&listing.stdout, &table, &path.rif)
                };
            }
        }
        if let Some(rule) = entry.get("rule")
            && rule["family"] == "netdev"
            && rule["table"] == expected["table"]
            && rule["chain"] == "ingress"
        {
            rules.push(rule["expr"].clone());
        }
    }
    Ok(selected && rules == ethernet_rules(ep)?)
}

pub(super) fn ensure_vm_tap_endpoint(
    config: &NetworkConfig,
    ep: &Endpoint,
) -> Result<(), DataplaneError> {
    let p = Path::new(ep)?;
    let links = p.inspect()?;
    if links.bridge.is_none() {
        let host_links = inventory("ip", &["-j", "-d", "link", "show"])?;
        create_owned_bridge(&p, &host_links)?;
    }
    if links.tap.is_none() {
        create_owned_tap(&p.tap, &p.owner)?;
    }
    if links.peer.is_none() {
        checked(
            "ip",
            &[
                "link", "add", &p.host, "type", "veth", "peer", "name", &p.rif, "netns", &p.router,
            ],
        )?;
        checked("ip", &["link", "set", &p.host, "alias", &p.owner])?;
        checked(
            "ip",
            &["-n", &p.router, "link", "set", &p.rif, "alias", &p.owner],
        )?;
    }
    install_ethernet_guard(&p, ep)?;
    for (port, link) in [(&p.tap, links.tap), (&p.host, links.peer)] {
        if link.as_ref().is_none_or(|l| l["master"] != p.bridge) {
            checked("ip", &["link", "set", port, "master", &p.bridge])?;
        }
        if !port_vlan(port)? {
            checked(
                "bridge",
                &["vlan", "add", "dev", port, "vid", "1", "pvid", "untagged"],
            )?;
        }
        checked("ip", &["link", "set", port, "addrgenmode", "none", "up"])?;
    }
    checked(
        "ip",
        &["link", "set", &p.bridge, "addrgenmode", "none", "up"],
    )?;
    checked("ip", &["-n", &p.router, "link", "set", &p.rif, "up"])?;
    let (transit, _, prefix) = transit_pair(ep)?;
    replace_address(&p.router, transit, prefix, &p.rif)?;
    let host = address_cidr(ep.address, if ep.address.is_ipv4() { 32 } else { 128 });
    let mut args = vec!["-n", &p.router, "route", "replace", &host, "dev", &p.rif];
    let dns = docker_dns_address(config).to_string();
    if config.dns.as_ref().is_some_and(|d| d.enabled) {
        args.extend(["src", &dns]);
    }
    checked("ip", &args)?;
    // Pin the only next-hop on this path, including for ARP/ND traffic.
    checked(
        "ip",
        &[
            "-n",
            &p.router,
            "neigh",
            "replace",
            &ep.address.to_string(),
            "lladdr",
            identity(ep)?.0,
            "nud",
            "permanent",
            "dev",
            &p.rif,
        ],
    )?;
    Ok(())
}

/// Hold the sole queue from the preflight through deletion. A guest cannot
/// claim the queue between the availability check and disabling forwarding.
pub(super) struct Removal<'a> {
    ep: &'a Endpoint,
    queue: Option<(u64, fs::File)>,
}

impl<'a> Removal<'a> {
    pub(super) fn prepare(ep: &'a Endpoint) -> Result<Self, DataplaneError> {
        let path = Path::new(ep)?;
        let links = path.inspect()?;
        let queue = match links.tap {
            Some(tap) => {
                let index = tap["ifindex"]
                    .as_u64()
                    .ok_or_else(|| invalid("missing TAP index"))?;
                Some((index, open_tap_queue(&path.tap, 0)?))
            }
            None => None,
        };
        Ok(Self { ep, queue })
    }

    pub(super) fn remove(self) -> Result<(), DataplaneError> {
        let p = Path::new(self.ep)?;
        let links = p.inspect()?;
        match (links.tap, self.queue) {
            (None, None) => (),
            (Some(tap), Some((index, queue))) if tap["ifindex"] == index => {
                // SAFETY: this descriptor holds the verified TAP's only queue.
                if unsafe { libc::ioctl(queue.as_raw_fd(), libc::TUNSETPERSIST, 0) } < 0 {
                    return Err(invalid(format!(
                        "remove TAP {}: {}",
                        p.tap,
                        io::Error::last_os_error()
                    )));
                }
                drop(queue);
            }
            _ => return Err(invalid(format!("TAP {} changed during removal", p.tap))),
        }
        if links.peer.is_some() {
            checked("ip", &["link", "del", &p.host])?;
        }
        if links.bridge.is_some() {
            checked("ip", &["link", "del", &p.bridge])?;
        }
        if namespace_names()?.contains(&p.router) {
            let table = format!("vnet_{}", p.tap);
            let script = format!("add table netdev {table}\ndelete table netdev {table}\n");
            checked_stdin(
                "ip",
                &["netns", "exec", &p.router, "nft", "-f", "-"],
                &script,
            )?;
        }
        Ok(())
    }
}

pub(super) fn remove_vm_tap_endpoint(ep: &Endpoint) -> Result<(), DataplaneError> {
    Removal::prepare(ep)?.remove()
}

fn has_address(
    router: &str,
    dev: &str,
    address: IpAddr,
    prefix: u8,
) -> Result<bool, DataplaneError> {
    Ok(
        inventory("ip", &["-j", "-n", router, "addr", "show", "dev", dev])?
            .iter()
            .filter_map(|l| l["addr_info"].as_array())
            .flatten()
            .any(|a| a["local"] == address.to_string() && a["prefixlen"] == prefix),
    )
}

pub(super) fn ready(ep: &Endpoint) -> Result<bool, DataplaneError> {
    let p = Path::new(ep)?;
    let links = p.inspect()?;
    let (Some(t), Some(b), Some(h), Some(r)) = (links.tap, links.bridge, links.peer, links.rif)
    else {
        return Ok(false);
    };
    if t["master"] != p.bridge
        || h["master"] != p.bridge
        || ![t, b, h, r].iter().all(|l| {
            l["flags"]
                .as_array()
                .is_some_and(|f| f.iter().any(|s| s == "UP"))
        })
        || !port_vlan(&p.tap)?
        || !port_vlan(&p.host)?
        || !ethernet_guard_ready(&p, ep)?
    {
        return Ok(false);
    }
    let (transit, _, prefix) = transit_pair(ep)?;
    let neighbors = inventory(
        "ip",
        &["-j", "-n", &p.router, "neigh", "show", "dev", &p.rif],
    )?;
    Ok(has_address(&p.router, &p.rif, transit, prefix)?
        && neighbors.iter().any(|n| {
            n["dst"] == ep.address.to_string()
                && n["lladdr"]
                    .as_str()
                    .is_some_and(|m| m.eq_ignore_ascii_case(ep.mac.as_deref().unwrap_or("")))
                && n["state"]
                    .as_array()
                    .is_some_and(|s| s.iter().any(|v| v == "PERMANENT"))
        }))
}

fn settings(config: &NetworkConfig, ep: &Endpoint) -> Result<VmTapInfo, DataplaneError> {
    let p = Path::new(ep)?;
    let subnet = config
        .subnets
        .iter()
        .find(|s| s.name == ep.subnet)
        .ok_or_else(|| invalid("unknown VM subnet"))?;
    let dns = config.dns.as_ref().filter(|d| d.enabled);
    Ok(VmTapInfo {
        tap_name: p.tap,
        address: ep.address,
        prefix_length: subnet.cidr.prefix_len(),
        gateway: subnet_gateway_address(subnet.cidr)?,
        dns_address: dns.map(|_| docker_dns_address(config)),
        dns_domain: dns.map(|d| d.domain.clone()),
    })
}

pub(super) fn append_ingress(script: &mut String, ep: &Endpoint) -> Result<(), DataplaneError> {
    let (mac, _) = identity(ep)?;
    let rif = nft_quote(&router_if(ep));
    let rule = format!("add rule inet vnet ingress iifname {rif}");
    script.push_str(&format!("{rule} ether saddr != {mac} counter drop\n"));
    if ep.address.is_ipv4() {
        script.push_str(&format!(
            "{rule} meta nfproto ipv6 counter drop\n{rule} ip saddr != {} counter drop\n",
            ep.address
        ));
    } else {
        // DAD starts at ::; link-local sources are needed only for on-link ND.
        script.push_str(&format!("{rule} meta nfproto ipv4 counter drop\n{rule} ip6 saddr {{ ::, fe80::/10 }} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept\n{rule} ip6 saddr != {} counter drop\n",ep.address));
    }
    Ok(())
}

pub(crate) fn name(ep: &Endpoint) -> Result<String, DataplaneError> {
    Ok(Path::new(ep)?.tap)
}

pub(crate) fn info(config: &NetworkConfig, ep: &Endpoint) -> Result<VmTapInfo, DataplaneError> {
    let info = settings(config, ep)?;
    if !ready(ep)?
        || !endpoint_routes_ready(&ep.network, std::slice::from_ref(ep))?
        || !network_ready(config, ep, std::slice::from_ref(ep))?
    {
        return Err(invalid(format!("VM TAP for {} is not ready", ep.name)));
    }
    enforcement_fingerprint(config)?;
    Ok(info)
}

fn proxy_setting(ep: &Endpoint) -> String {
    let (family, setting) = if ep.address.is_ipv4() {
        ("ipv4", "proxy_arp")
    } else {
        ("ipv6", "proxy_ndp")
    };
    format!("net.{family}.conf.{}.{setting}", router_if(ep))
}

fn proxy_addresses(
    config: &NetworkConfig,
    ep: &Endpoint,
    endpoints: &[Endpoint],
) -> Result<HashSet<IpAddr>, DataplaneError> {
    let settings = settings(config, ep)?;
    let mut addresses = HashSet::from([settings.gateway]);
    let subnet = config
        .subnets
        .iter()
        .find(|s| s.name == ep.subnet)
        .ok_or_else(|| invalid("unknown VM subnet"))?;
    addresses.extend(
        endpoints
            .iter()
            .filter(|other| other.address != ep.address && subnet.cidr.contains(&other.address))
            .map(|other| other.address),
    );
    Ok(addresses)
}

fn ndp_entries(router: &str, rif: &str) -> Result<HashSet<IpAddr>, DataplaneError> {
    inventory(
        "ip",
        &[
            "-j", "-6", "-n", router, "neigh", "show", "proxy", "dev", rif,
        ],
    )?
    .iter()
    .map(|n| {
        n["dst"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| invalid("invalid proxy NDP inventory"))
    })
    .collect()
}

pub(super) fn reconcile_neighbors(
    config: &NetworkConfig,
    ep: &Endpoint,
    endpoints: &[Endpoint],
) -> Result<(), DataplaneError> {
    let router = router_namespace_name(&ep.network);
    let rif = router_if(ep);
    checked(
        "ip",
        &[
            "netns",
            "exec",
            &router,
            "sysctl",
            "-qw",
            &format!("{}=1", proxy_setting(ep)),
        ],
    )?;
    if ep.address.is_ipv6() {
        let wanted = proxy_addresses(config, ep, endpoints)?;
        let current = ndp_entries(&router, &rif)?;
        for addr in wanted.difference(&current) {
            checked(
                "ip",
                &[
                    "-6",
                    "-n",
                    &router,
                    "neigh",
                    "replace",
                    "proxy",
                    &addr.to_string(),
                    "dev",
                    &rif,
                ],
            )?;
        }
        for addr in current.difference(&wanted) {
            checked(
                "ip",
                &[
                    "-6",
                    "-n",
                    &router,
                    "neigh",
                    "del",
                    "proxy",
                    &addr.to_string(),
                    "dev",
                    &rif,
                ],
            )?;
        }
    }
    Ok(())
}

pub(super) fn network_ready(
    config: &NetworkConfig,
    ep: &Endpoint,
    endpoints: &[Endpoint],
) -> Result<bool, DataplaneError> {
    let router = router_namespace_name(&ep.network);
    let rif = router_if(ep);
    if !link_exists(Some(&router), &rif) {
        return Ok(false);
    }
    let settings = settings(config, ep)?;
    let prefix = if ep.address.is_ipv4() { 32 } else { 128 };
    if !has_address(&router, "lo", settings.gateway, prefix)?
        || (settings.dns_address.is_some() && !docker_dns_address_present(config, &router)?)
    {
        return Ok(false);
    }
    let proxy = checked(
        "ip",
        &["netns", "exec", &router, "sysctl", "-n", &proxy_setting(ep)],
    )?;
    Ok(proxy.stdout == b"1\n"
        && (ep.address.is_ipv4()
            || proxy_addresses(config, ep, endpoints)?.is_subset(&ndp_entries(&router, &rif)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (NetworkConfig, Endpoint) {
        let (config, mut ep) = super::super::tests::fixture("names".into());
        ep.attachment = EndpointAttachment::VmTap;
        ep.mac = Some("52:54:00:01:02:03".into());
        ep.domain_uuid = Some("c3548c1a-4265-49b4-b53e-6dc1ed079109".into());
        (config, ep)
    }

    #[test]
    fn vm_tap_names_fit_linux_and_distinguish_incarnations() {
        let (_, mut ep) = fixture();
        let path = Path::new(&ep).unwrap();
        for name in [&path.tap, &path.bridge, &path.host, &path.rif] {
            assert!(name.len() < libc::IFNAMSIZ);
        }
        assert_eq!(
            HashSet::from([&path.tap, &path.bridge, &path.host, &path.rif]).len(),
            4
        );
        assert_eq!(Path::new(&ep).unwrap().tap, path.tap);
        ep.id.push('2');
        let next = Path::new(&ep).unwrap();
        assert_ne!(path.owner, next.owner);
        assert_ne!(path.tap, next.tap);
    }

    #[test]
    fn legacy_nft_listing_requires_exact_ingress_device_in_chain_header() {
        let listing = b"table netdev vnet_test {\n\tchain ingress {\n\t\ttype filter hook ingress device \"r123\" priority 0; policy drop;\n\t}\n}\n";
        assert!(ingress_device_header(listing, "vnet_test", "r123"));
        assert!(!ingress_device_header(listing, "vnet_test", "r12"));
        assert!(!ingress_device_header(listing, "another", "r123"));
        let misplaced = b"table netdev vnet_test {\n chain ingress {\n type filter hook ingress device \"foreign\" priority 0; policy drop;\n type filter hook ingress device \"r123\" priority 0; policy drop;\n";
        assert!(!ingress_device_header(misplaced, "vnet_test", "r123"));
    }

    #[test]
    fn vm_tap_rejects_invalid_firewall_and_domain_identity() {
        let (_, mut ep) = fixture();
        ep.mac = Some("52:54:00:00:00:00 accept".into());
        assert!(append_ingress(&mut String::new(), &ep).is_err());
        ep.mac = Some("52:54:00:00:00:00".into());
        ep.domain_uuid = None;
        assert!(Path::new(&ep).is_err());
    }

    #[test]
    fn vm_tap_settings_follow_subnet_and_private_dns() {
        let (mut config, ep) = fixture();
        assert_eq!(settings(&config, &ep).unwrap().dns_address, None);
        config.dns = Some(vnet_core::DnsSpec {
            enabled: true,
            domain: "guest.test".into(),
            forwarding: Vec::new(),
        });
        let settings = settings(&config, &ep).unwrap();
        assert_eq!(settings.prefix_length, 24);
        assert_eq!(settings.gateway.to_string(), "10.211.1.1");
        assert_eq!(
            settings.dns_address,
            Some(IpAddr::V4(vnet_core::DOCKER_DNS_IPV4))
        );
        assert_eq!(settings.dns_domain.as_deref(), Some("guest.test"));
    }
}
