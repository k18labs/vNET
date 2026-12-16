//! Observers are optional decorations of an already applied firewall. Always
//! inspect the existing table and submit a single rule-only nft transaction.
use super::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

const ZERO_ID: &str = "00000000000000000000000000000000";

const MAX_SOURCES: usize = 64;
const MAX_OBSERVERS: usize = 4096;

fn counts<T: Eq + std::hash::Hash>(keys: impl Iterator<Item = T>) -> HashMap<T, usize> {
    let mut result = HashMap::new();
    for key in keys {
        *result.entry(key).or_default() += 1;
    }
    result
}

fn local_sources<'a>(
    config: &NetworkConfig,
    local: &'a [Endpoint],
    inventory: &[Endpoint],
) -> BTreeMap<&'a str, Vec<(String, &'a Endpoint)>> {
    let local_ids = counts(local.iter().map(|e| e.id.as_str()));
    let local_addresses = counts(local.iter().map(|e| e.address));
    let interfaces = counts(local.iter().map(router_if));
    let policy_addresses = counts(inventory.iter().map(|e| e.address));
    let mut policy_ids = HashMap::new();
    for endpoint in inventory {
        policy_ids
            .entry(endpoint.id.as_str())
            .and_modify(|e| *e = None)
            .or_insert(Some(endpoint));
    }
    let mut subnets = BTreeMap::<_, Vec<_>>::new();
    for endpoint in local {
        let interface = router_if(endpoint);
        let id = endpoint.id.as_str();
        if !matches!(
            endpoint.attachment,
            EndpointAttachment::Namespace | EndpointAttachment::Docker
        ) || endpoint.network != config.network.name
            || id.len() != 32
            || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || local_ids[id] != 1
            || local_addresses[&endpoint.address] != 1
            || interfaces[&interface] != 1
            || policy_addresses.get(&endpoint.address) != Some(&1)
            || !policy_ids.get(id).copied().flatten().is_some_and(|e| {
                e.attachment != EndpointAttachment::VmTap
                    && e.network == endpoint.network
                    && e.subnet == endpoint.subnet
                    && e.address == endpoint.address
            })
            || !config
                .subnets
                .iter()
                .any(|s| s.name == endpoint.subnet && s.cidr.contains(&endpoint.address))
        {
            continue;
        }
        subnets
            .entry(endpoint.subnet.as_str())
            .or_default()
            .push((interface, endpoint));
    }
    for entries in subnets.values_mut() {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    }
    subnets
}

pub(super) struct SubnetObserver {
    pub subnet: String,
    pub selector: String,
    pub policy_id: String,
    pub decision: &'static str,
}

// Reserve all baseline logs, including the terminal and peering observers,
// before allocating extra rules in enforcement order.
pub(super) fn expand_sources(
    capture: DecisionCaptureConfig,
    script: String,
    config: &NetworkConfig,
    local: &[Endpoint],
    inventory: &[Endpoint],
    subnet_observers: &BTreeMap<String, SubnetObserver>,
) -> Result<String, DataplaneError> {
    use std::fmt::Write;
    let required = script
        .lines()
        .filter(|line| line.ends_with(" snaplen 0 queue-threshold 1"))
        .count();
    let mut available =
        MAX_OBSERVERS
            .checked_sub(required)
            .ok_or(DataplaneError::CaptureObserverLimit {
                required,
                limit: MAX_OBSERVERS,
            })?;
    if subnet_observers.is_empty() || available < 2 {
        return Ok(script);
    }
    let subnets = local_sources(config, local, inventory);
    let mut output = String::new();
    for line in script.lines() {
        let expansion = subnet_observers.get(line).and_then(|observer| {
            subnets
                .get(observer.subnet.as_str())
                .map(|entries| (observer, entries))
        });
        if let Some((observer, entries)) = expansion
            .filter(|(_, entries)| entries.len() <= MAX_SOURCES && 2 * entries.len() <= available)
        {
            available -= 2 * entries.len();
            let mut emit = |suffix: String, id| {
                let selector = format!("{} {suffix}", observer.selector);
                let rule = capture.log_rule_with_endpoint(
                    "forward",
                    &selector,
                    &observer.policy_id,
                    observer.decision,
                    id,
                );
                writeln!(output, "{rule}").unwrap();
            };
            let mut interfaces = vec![];
            for (interface, endpoint) in entries {
                let iface = nft_quote(interface);
                let family = if endpoint.address.is_ipv4() {
                    "ip"
                } else {
                    "ip6"
                };
                emit(
                    format!("iifname {iface} {family} saddr {}", endpoint.address),
                    Some(&endpoint.id),
                );
                emit(
                    format!("iifname {iface} {family} saddr != {}", endpoint.address),
                    None,
                );
                interfaces.push(iface);
            }
            let excluded = if interfaces.len() == 1 {
                interfaces.pop().unwrap()
            } else {
                format!("{{ {} }}", interfaces.join(", "))
            };
            emit(format!("iifname != {excluded}"), None);
        } else {
            writeln!(output, "{line}").unwrap();
        }
    }
    Ok(output)
}

fn invalid() -> DataplaneError {
    DataplaneError::Authority("cannot match decision observers to installed vNET policy".into())
}

pub(crate) fn inventory(router: &str) -> Result<Vec<Value>, DataplaneError> {
    let output = checked(
        "ip",
        &[
            "netns", "exec", router, "nft", "-jsa", "list", "table", "inet", "vnet",
        ],
    )?;
    #[derive(serde::Deserialize)]
    struct Table {
        nftables: Vec<Value>,
    }
    let table: Table = serde_json::from_slice(&output.stdout).map_err(|_| invalid())?;
    if !table
        .nftables
        .iter()
        .any(|row| row["table"]["family"] == "inet" && row["table"]["name"] == "vnet")
    {
        return Err(invalid());
    }
    Ok(table.nftables)
}

// Use stateless JSON so the same recognition is used for edits, health and
// fingerprinting. Handles and nft version metadata are not enforcement state.
pub(super) fn enforcement_policy(mut rows: Vec<Value>) -> Result<Vec<u8>, DataplaneError> {
    rows.retain(|row| row.get("metainfo").is_none() && observer(&row["rule"]).is_none());
    for row in &mut rows {
        for object in row.as_object_mut().ok_or_else(invalid)?.values_mut() {
            object.as_object_mut().ok_or_else(invalid)?.remove("handle");
        }
    }
    serde_json::to_vec(&rows).map_err(|_| invalid())
}

fn new_flow() -> Value {
    json!({"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"new"}})
}

fn address(expr: &Value, family: &str, field: &str, op: &str) -> bool {
    let m = &expr["match"];
    let right = &m["right"];
    let addr = right.as_str().or_else(|| right["prefix"]["addr"].as_str());
    m["left"] == json!({"payload":{"protocol":family,"field":field}})
        && m["op"] == op
        && addr
            .and_then(|a| a.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_ipv4() == (family == "ip"))
}

fn policy_selector(matches: &[Value]) -> bool {
    let [src, dst, rest @ ..] = matches else {
        return false;
    };
    let Some(family @ ("ip" | "ip6")) = src["match"]["left"]["payload"]["protocol"].as_str() else {
        return false;
    };
    if !address(src, family, "saddr", "==") || !address(dst, family, "daddr", "==") {
        return false;
    }
    // Peering may further restrict one or both subnet matches to endpoints.
    let mut rest = rest;
    for field in ["saddr", "daddr"] {
        if rest
            .first()
            .is_some_and(|expr| address(expr, family, field, "=="))
        {
            rest = &rest[1..];
        }
    }
    let [proto] = rest else {
        return rest.is_empty();
    };
    let m = &proto["match"];
    let left = &m["left"];
    let right = &m["right"];
    m["op"] == "=="
        && ((left == &json!({"payload":{"protocol":"ip","field":"protocol"}}) && right == "icmp")
            || (left == &json!({"meta":{"key":"l4proto"}})
                && matches!(right.as_str(), Some("ipv6-icmp" | "tcp" | "udp")))
            || (matches!(left["payload"]["protocol"].as_str(), Some("tcp" | "udp"))
                && left["payload"]["field"] == "dport"
                && (right.is_u64()
                    || right["set"]
                        .as_array()
                        .is_some_and(|ports| ports.iter().all(Value::is_u64)))))
}

fn reply_deny_selector(matches: &[Value], sampled: bool) -> bool {
    let matches = if sampled {
        let Some((limit, selectors)) = matches.split_last() else {
            return false;
        };
        if *limit != json!({"limit":{"rate":10,"burst":50,"per":"second"}}) {
            return false;
        }
        selectors
    } else {
        matches
    };
    let [state, direction, source, destination, rest @ ..] = matches else {
        return false;
    };
    if *state != json!({"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"established"}})
        || *direction
            != json!({"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}})
    {
        return false;
    }
    let family = ["ip", "ip6"].into_iter().find(|family| {
        [source, destination]
            .iter()
            .zip(["saddr", "daddr"])
            .all(|(expr, field)| {
                let m = &expr["match"];
                let addr = m["right"]
                    .as_str()
                    .or_else(|| m["right"]["prefix"]["addr"].as_str());
                m["op"] == "=="
                    && m["left"]
                        == json!({"ct":{"key":format!("{family} {field}"),"dir":"original"}})
                    && addr
                        .and_then(|value| value.parse::<IpAddr>().ok())
                        .is_some_and(|ip| ip.is_ipv4() == (*family == "ip"))
            })
    });
    if family.is_none() || rest.len() > 2 {
        return false;
    }
    rest.iter().all(|expr| {
        let m = &expr["match"];
        let left = &m["left"];
        let right = &m["right"];
        let payload_port = matches!(left["payload"]["protocol"].as_str(), Some("tcp" | "udp"))
            && left["payload"]["field"] == "sport"
            && (right.is_u64()
                || right["set"]
                    .as_array()
                    .is_some_and(|ports| ports.iter().all(Value::is_u64)));
        m["op"] == "=="
            && (left == &json!({"ct":{"key":"protocol"}})
                && matches!(right.as_str(), Some("tcp" | "udp" | "icmp" | "ipv6-icmp"))
                || left == &json!({"payload":{"protocol":"ip","field":"protocol"}})
                    && right == "icmp"
                || left == &json!({"meta":{"key":"l4proto"}})
                    && matches!(right.as_str(), Some("tcp" | "udp" | "ipv6-icmp"))
                || payload_port)
    })
}

fn ingress_selector(matches: &[Value]) -> bool {
    let [iface, source, transit, rest @ ..] = matches else {
        return false;
    };
    let Some(name) = iface["match"]["right"].as_str() else {
        return false;
    };
    if name.len() != 13
        || !name.starts_with('r')
        || !name[1..].bytes().all(|c| c.is_ascii_hexdigit())
        || iface["match"]["op"] != "=="
        || iface["match"]["left"] != json!({"meta":{"key":"iifname"}})
    {
        return false;
    }
    let family = if rest.is_empty() { "ip" } else { "ip6" };
    address(source, family, "saddr", "!=")
        && address(transit, family, "saddr", "!=")
        && (rest.is_empty()
            || (rest.len() == 2
                && rest.iter().all(|m| address(m, family, "saddr", "!="))
                && rest[0]["match"]["right"] == json!({"prefix":{"addr":"fe80::","len":10}})
                && rest[1]["match"]["right"] == "::"))
}

fn router_interface(name: &str) -> bool {
    name.len() == 13
        && name.starts_with('r')
        && name[1..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn iface_match(name: impl serde::Serialize, op: &str) -> Value {
    json!({"match":{"op":op,"left":{"meta":{"key":"iifname"}},"right":name}})
}

fn host_match(family: &str, op: &str, host: &str) -> Value {
    json!({"match":{"op":op,"left":{"payload":{"protocol":family,"field":"saddr"}},"right":host}})
}

fn iface_name<'a>(expr: &'a Value, op: &str) -> Option<&'a str> {
    let name = expr["match"]["right"].as_str()?;
    (router_interface(name) && *expr == iface_match(name, op)).then_some(name)
}

fn partition_selector(base: &[Value], suffix: &[Value], version: &str) -> bool {
    let Some(family) = base
        .first()
        .and_then(|e| e["match"]["left"]["payload"]["protocol"].as_str())
    else {
        return false;
    };
    if let [iface, addr] = suffix
        && iface_name(iface, "==").is_some()
    {
        let op = if version == "v2" { "==" } else { "!=" };
        return addr["match"]["right"].as_str().is_some_and(|host| {
            host.parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_ipv4() == (family == "ip"))
                && *addr == host_match(family, op, host)
        });
    }
    version == "v1" && exclusions(suffix).is_some()
}

fn exclusions(suffix: &[Value]) -> Option<Vec<&str>> {
    let [expr] = suffix else { return None };
    if let Some(name) = iface_name(expr, "!=") {
        return Some(vec![name]);
    }
    let right = &expr["match"]["right"];
    let set = right["set"].as_array()?;
    if !(2..=MAX_SOURCES).contains(&set.len()) || *expr != iface_match(json!({"set":set}), "!=") {
        return None;
    }
    let mut names: Vec<_> = set
        .iter()
        .map(|e| e.as_str().filter(|name| router_interface(name)))
        .collect::<Option<_>>()?;
    names.sort_unstable();
    (!names.windows(2).any(|p| p[0] == p[1])).then_some(names)
}

/// Only the exact vNET namespace, selector shapes and final log statement
/// qualify. A comment, counter, verdict or any other statement is enforcement.
pub(super) fn observer(rule: &Value) -> Option<DecisionCaptureConfig> {
    if rule["family"] != "inet" || rule["table"] != "vnet" || rule.get("comment").is_some() {
        return None;
    }
    let (last, matches) = rule["expr"].as_array()?.split_last()?;
    let log = &last["log"];
    let prefix = log["prefix"].as_str()?;
    let (version, body) = prefix.split_once(':')?;
    if !matches!(version, "v1" | "v2") {
        return None;
    }
    let mut fields = body.split(':');
    let generation = fields.next()?.parse().ok()?;
    let id = fields.next()?;
    let decision = fields.next()?;
    if version == "v2" {
        let endpoint_id = fields.next()?;
        if (decision != "anti_spoof"
            && (id == ZERO_ID || !matches!(decision, "allow" | "deny" | "reply_denied")))
            || endpoint_id.len() != 32
            || !endpoint_id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
    }
    let group = u16::try_from(log["group"].as_u64()?).ok()?;
    let config = DecisionCaptureConfig { group, generation }
        .validate()
        .ok()?;
    if fields.next().is_some()
        || id.len() != 32
        || !id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        || last != &log_statement(group, prefix)
        || (decision != "reply_denied"
            && !matches.iter().all(|m| {
                m.as_object()
                    .is_some_and(|obj| obj.len() == 1 && obj.contains_key("match"))
            }))
    {
        return None;
    }
    let valid = match (rule["chain"].as_str()?, decision, matches) {
        ("ingress", "anti_spoof", _) => id == ZERO_ID && ingress_selector(matches),
        ("forward", "deny", [state]) => id == ZERO_ID && *state == new_flow(),
        ("forward", "allow" | "deny", [state, selector @ ..]) => {
            let split = selector
                .iter()
                .position(|e| e["match"]["left"] == json!({"meta":{"key":"iifname"}}));
            let (base, suffix) = selector.split_at(split.unwrap_or(selector.len()));
            id != ZERO_ID
                && *state == new_flow()
                && policy_selector(base)
                && (suffix.is_empty() || partition_selector(base, suffix, version))
        }
        ("forward", "reply_denied", selector) => {
            id != ZERO_ID && reply_deny_selector(selector, true)
        }
        _ => false,
    };
    valid.then_some(config)
}

fn log_statement(group: u16, prefix: &str) -> Value {
    json!({"log":{"prefix":prefix, "group":group, "snaplen":0, "queue-threshold":1}})
}

// Every expanded pair must cover exactly one interface. Its exact source,
// complementary source and final interface exclusions form a partition.
fn group_matches(group: &[&Value], decision: &str, selector: &[Value]) -> bool {
    let mut parts = vec![];
    let mut policy = None;
    for rule in group {
        let Some((log, actual)) = rule["expr"].as_array().and_then(|e| e.split_last()) else {
            return false;
        };
        let Some(prefix) = log["log"]["prefix"].as_str() else {
            return false;
        };
        let Some(extra) = actual.strip_prefix(selector) else {
            return false;
        };
        let fields: Vec<_> = prefix.split(':').collect();
        if fields.get(3) != Some(&decision)
            || policy.replace(fields[2]).is_some_and(|id| id != fields[2])
        {
            return false;
        }
        parts.push((extra, fields));
    }
    if let [(extra, _)] = parts.as_slice() {
        return if decision == "reply_denied" {
            *extra == [json!({"limit":{"rate":10,"burst":50,"per":"second"}})]
        } else {
            extra.is_empty()
        };
    }
    if !matches!(decision, "allow" | "deny") {
        return false;
    }
    let Some(((remaining, final_tag), pairs)) = parts.split_last() else {
        return false;
    };
    let Some(interfaces) = exclusions(remaining) else {
        return false;
    };
    if final_tag[0] != "v1" || interfaces.len() * 2 != pairs.len() {
        return false;
    }
    let mut previous = "";
    let mut ids = std::collections::HashSet::new();
    let mut addresses = std::collections::HashSet::new();
    for (pair, exclusion) in pairs.chunks_exact(2).zip(interfaces) {
        let [(exact, tag), (other, unknown)] = pair else {
            return false;
        };
        let [iface, addr] = *exact else { return false };
        let Some(name) = iface_name(iface, "==") else {
            return false;
        };
        let Some(host) = addr["match"]["right"].as_str() else {
            return false;
        };
        let Some(family) = addr["match"]["left"]["payload"]["protocol"].as_str() else {
            return false;
        };
        if tag[0] != "v2"
            || unknown != final_tag
            || !ids.insert(tag[4])
            || !addresses.insert(host)
            || name <= previous
            || exclusion != name
            || *other != [iface.clone(), host_match(family, "!=", host)]
        {
            return false;
        }
        previous = name;
    }
    true
}

fn anchor_selector(chain: &str, rule: &Value) -> Option<(&'static str, Vec<Value>)> {
    let (verdict, selectors) = rule["expr"].as_array()?.split_last()?;
    let drop = *verdict == json!({"drop":null});
    if chain == "ingress" {
        return (drop && ingress_selector(selectors)).then(|| ("anti_spoof", selectors.to_vec()));
    }
    let selectors = selectors.strip_suffix(&[json!({"counter":null})])?;
    if drop && policy_selector(selectors) {
        let mut expr = vec![new_flow()];
        expr.extend_from_slice(selectors);
        return Some(("deny", expr));
    }
    if drop && reply_deny_selector(selectors, false) {
        return Some(("reply_denied", selectors.to_vec()));
    }
    let (state, policy) = selectors.split_first()?;
    (*verdict == json!({"accept":null}) && *state == new_flow() && policy_selector(policy))
        .then(|| ("allow", selectors.to_vec()))
}

fn handle(rule: &Value) -> Result<u64, DataplaneError> {
    rule["handle"]
        .as_u64()
        .filter(|h| *h > 0)
        .ok_or_else(invalid)
}

// nft lists anonymous interface sets in kernel order. Only their membership
// is significant; every other selector and the complete log must match.
fn same_expressions(current: &Value, expected: &Value) -> bool {
    if current == expected {
        return true;
    }
    let (Some(actual), Some(wanted)) = (current.as_array(), expected.as_array()) else {
        return false;
    };
    if actual.len() != wanted.len() || actual.len() < 2 {
        return false;
    }
    let i = actual.len() - 2;
    actual[..i] == wanted[..i]
        && actual[i + 1] == wanted[i + 1]
        && exclusions(&actual[i..i + 1])
            .is_some_and(|names| Some(names) == exclusions(&wanted[i..i + 1]))
}

fn edits(
    rows: &[Value],
    desired: Option<(&str, DecisionCaptureConfig)>,
) -> Result<String, DataplaneError> {
    let mut commands = vec![];
    for chain in ["ingress", "forward"] {
        let mut enforcement = vec![];
        let mut current = vec![];
        for rule in rows
            .iter()
            .filter_map(|row| row.get("rule"))
            .filter(|rule| rule["chain"] == chain)
        {
            if observer(rule).is_some() {
                current.push((enforcement.len(), rule));
            } else {
                enforcement.push(rule);
            }
        }
        let expected = match desired {
            Some((script, capture)) => expected_rules(chain, &enforcement, script, capture)?,
            None => vec![],
        };
        if current.len() == expected.len()
            && current
                .iter()
                .zip(&expected)
                .all(|((a, actual), (b, wanted))| {
                    a == b && same_expressions(&actual["expr"], &wanted["expr"])
                })
        {
            continue;
        }
        for (_, rule) in current {
            commands.push(json!({"delete":{"rule":{"family":"inet","table":"vnet","chain":chain,"handle":handle(rule)?}}}));
        }
        for (index, mut rule) in expected {
            if let Some(anchor) = enforcement.get(index) {
                rule["handle"] = json!(handle(anchor)?);
                commands.push(json!({"insert":{"rule":rule}}));
            } else {
                commands.push(json!({"add":{"rule":rule}}));
            }
        }
    }
    Ok(if commands.is_empty() {
        String::new()
    } else {
        json!({"nftables":commands}).to_string()
    })
}

// The generator determines order and opaque IDs. Count all non-observer rules
// (including gateway and VM TAP rules) rather than locating a verdict by a
// user-controlled comment. Use the kernel's normalized match expressions at
// that position, never a counter, verdict or arbitrary statement.
// The compiler appends these predicates after the policy selector. Translate
// only this closed grammar; base matches come from the fingerprinted anchor.
fn generated_partition(selector: &str) -> Result<Vec<Value>, DataplaneError> {
    let Some((_, extra)) = selector.split_once(" iifname ") else {
        return Ok(vec![]);
    };
    if let Some(excluded) = extra.strip_prefix("!= ") {
        let right = if let Some(set) = excluded
            .strip_prefix("{ ")
            .and_then(|s| s.strip_suffix(" }"))
        {
            let names: Vec<String> = set
                .split(", ")
                .map(serde_json::from_str)
                .collect::<Result<_, _>>()
                .map_err(|_| invalid())?;
            json!({"set":names})
        } else {
            json!(serde_json::from_str::<String>(excluded).map_err(|_| invalid())?)
        };
        return Ok(vec![iface_match(right, "!=")]);
    }
    let words: Vec<_> = extra.split_ascii_whitespace().collect();
    let (name, family, op, host) = match words.as_slice() {
        [name, family, "saddr", host] => (name, family, "==", host),
        [name, family, "saddr", "!=", host] => (name, family, "!=", host),
        _ => return Err(invalid()),
    };
    let name: String = serde_json::from_str(name).map_err(|_| invalid())?;
    Ok(vec![iface_match(name, "=="), host_match(family, op, host)])
}

fn expected_rules(
    chain: &str,
    enforcement: &[&Value],
    script: &str,
    capture: DecisionCaptureConfig,
) -> Result<Vec<(usize, Value)>, DataplaneError> {
    let start = format!("add rule inet vnet {chain} ");
    let log = format!(" log group {} prefix \"", capture.group);
    let mut rules = vec![];
    let mut index = 0;
    let mut pending = vec![];
    for line in script.lines().filter_map(|line| line.strip_prefix(&start)) {
        if let Some((selector, suffix)) = line.split_once(&log) {
            let tag = suffix
                .strip_suffix("\" snaplen 0 queue-threshold 1")
                .ok_or_else(invalid)?;
            pending.push((tag, generated_partition(selector)?));
            continue;
        }
        let anchor = enforcement.get(index).ok_or_else(|| {
            DataplaneError::Authority(format!(
                "decision observer script has extra enforcement rule at index {index}"
            ))
        })?;
        let comment = line
            .rsplit_once(" comment ")
            .map(|(_, text)| serde_json::from_str::<String>(text))
            .transpose()
            .map_err(|_| invalid())?;
        if anchor["family"] != "inet"
            || anchor["table"] != "vnet"
            || comment.as_deref() != anchor["comment"].as_str()
        {
            return Err(DataplaneError::Authority(format!(
                "decision observer rule mismatch at index {index}"
            )));
        }
        if !pending.is_empty() {
            let (decision, selector) = anchor_selector(chain, anchor).ok_or_else(|| {
                DataplaneError::Authority(format!(
                    "cannot classify installed decision rule at index {index}"
                ))
            })?;
            let group_start = rules.len();
            for (prefix, extra) in pending.drain(..) {
                let mut expr = selector.clone();
                if decision == "reply_denied" {
                    expr.push(json!({"limit":{"rate":10,"burst":50,"per":"second"}}));
                }
                expr.extend(extra);
                expr.push(log_statement(capture.group, prefix));
                let rule = json!({"family":"inet","table":"vnet","chain":chain,"expr":expr});
                if observer(&rule) != Some(capture) {
                    return Err(invalid());
                }
                rules.push((index, rule));
            }
            let group: Vec<_> = rules[group_start..].iter().map(|(_, r)| r).collect();
            if !group_matches(&group, decision, &selector) {
                return Err(invalid());
            }
        }
        index += 1;
    }
    if index != enforcement.len() || pending.len() != usize::from(chain == "forward") {
        return Err(invalid());
    }
    if let Some((prefix, extra)) = pending.pop() {
        if !extra.is_empty() || prefix != format!("v1:{}:{ZERO_ID}:deny", capture.generation) {
            return Err(invalid());
        }
        rules.push((index, json!({"family":"inet","table":"vnet","chain":chain,"expr":[new_flow(),log_statement(capture.group,prefix)]})));
    }
    Ok(rules)
}

pub(crate) fn changes(
    config: &NetworkConfig,
    endpoints: &[Endpoint],
    policy_endpoints: &[Endpoint],
    peers: &[vnet_core::PeeringNetworkSpec],
    capture: Option<DecisionCaptureConfig>,
    expected_fingerprint: &str,
) -> Result<String, DataplaneError> {
    // Use the exact snapshot from which the handles will be taken. A rule
    // with a familiar comment but a different selector must not be relabelled.
    let (fingerprint, rows) = enforcement_snapshot(config)?;
    if fingerprint != expected_fingerprint {
        return Err(invalid());
    }
    let Some(capture) = capture else {
        return edits(&rows, None);
    };
    let gateway = gateway::build(config, endpoints)?;
    let script = firewall_script_with_decision_capture(
        config,
        endpoints,
        policy_endpoints,
        gateway.as_ref(),
        peers,
        Some(capture),
    )?;
    if !rows.iter().any(|row| {
        row["chain"]["name"] == "forward"
            && row["chain"]["hook"] == "forward"
            && row["chain"]["policy"] == "drop"
    }) {
        return Err(invalid());
    }
    edits(&rows, Some((&script, capture)))
}

pub(crate) fn clear(network: &str) -> Result<(), DataplaneError> {
    let router = router_namespace_name(network);
    if !authority::namespace_present(&router)? {
        return Ok(());
    }
    let rows = match inventory(&router) {
        Err(error) if authority::nft_table_missing(&error) => return Ok(()),
        other => other?,
    };
    apply(network, &edits(&rows, None)?)
}

pub(crate) fn apply(network: &str, script: &str) -> Result<(), DataplaneError> {
    if !script.is_empty() {
        checked_stdin(
            "ip",
            &[
                "netns",
                "exec",
                &router_namespace_name(network),
                "nft",
                "-j",
                "-f",
                "-",
            ],
            script,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPTURE: DecisionCaptureConfig = DecisionCaptureConfig {
        group: 7,
        generation: 3,
    };

    fn terminal() -> Value {
        json!({"family":"inet","table":"vnet","chain":"forward","handle":13,
            "expr":[new_flow(),log_statement(7, &format!("v1:3:{ZERO_ID}:deny"))]})
    }

    #[test]
    fn source_inventory_excludes_ambiguous_and_disagreeing_endpoints() {
        let (config, mut endpoint) = super::super::tests::fixture("source-inventory".into());
        endpoint.id = "123456789abcdef0123456789abcdef0".into();
        let single = |e: &Endpoint| vec![e.clone()];
        let entries = |local: &[Endpoint], policy: &[Endpoint]| {
            local_sources(&config, local, policy)
                .values()
                .map(Vec::len)
                .sum::<usize>()
        };
        for attachment in [EndpointAttachment::Namespace, EndpointAttachment::Docker] {
            endpoint.attachment = attachment;
            assert_eq!(entries(&single(&endpoint), &single(&endpoint)), 1);
        }
        for change in [
            "id", "address", "subnet", "network", "absent", "vm", "invalid", "outside", "family",
        ] {
            let mut local = endpoint.clone();
            let mut policy = endpoint.clone();
            match change {
                "id" => policy.id = "a".repeat(32),
                "address" => policy.address = "10.211.1.4".parse().unwrap(),
                "subnet" => policy.subnet = "other".into(),
                "network" => policy.network = "other".into(),
                "absent" => {
                    assert_eq!(entries(&[], &single(&policy)), 0);
                    continue;
                }
                "vm" => local.attachment = EndpointAttachment::VmTap,
                "invalid" => {
                    local.id = "unsafe:id".into();
                    policy.id = local.id.clone();
                }
                "outside" | "family" => {
                    local.address = if change == "family" {
                        "fd00::1"
                    } else {
                        "10.210.0.2"
                    }
                    .parse()
                    .unwrap();
                    policy.address = local.address;
                }
                _ => unreachable!(),
            }
            assert_eq!(entries(&single(&local), &single(&policy)), 0, "{change}");
        }
        for collision in ["id", "address", "interface"] {
            let mut second = endpoint.clone();
            if collision != "id" {
                second.id = "a".repeat(32);
            }
            if collision != "address" {
                second.address = "10.211.1.3".parse().unwrap();
            }
            if collision != "interface" {
                second.name = "another".into();
            }
            let both = [endpoint.clone(), second];
            assert_eq!(entries(&both, &single(&endpoint)), 0, "local {collision}");
            if collision != "interface" {
                assert_eq!(entries(&single(&endpoint), &both), 0, "policy {collision}");
            }
        }
    }

    #[test]
    fn partition_group_requires_all_pairs_at_one_matching_anchor() {
        let policy = "a".repeat(32);
        let base = vec![
            new_flow(),
            host_match("ip", "==", "10.0.0.1"),
            json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"10.0.0.2"}}),
        ];
        let mut anchor = base.clone();
        anchor.extend([json!({"counter":null}), json!({"accept":null})]);
        let anchor =
            json!({"family":"inet","table":"vnet","chain":"forward","expr":anchor,"handle":20});
        let mut rows = vec![];
        let unknown = format!("v1:3:{policy}:allow");
        let names = ["r000000000001", "r000000000002"];
        let mut add = |suffix: Vec<Value>, tag: &str| {
            let mut expr = base.clone();
            expr.extend(suffix);
            expr.push(log_statement(7, tag));
            rows.push(json!({"rule":{"family":"inet","table":"vnet","chain":"forward","expr":expr,"handle":rows.len()+1}}));
        };
        for (i, name) in names.iter().enumerate() {
            let host = format!("10.0.0.{}", i + 1);
            add(
                vec![iface_match(name, "=="), host_match("ip", "==", &host)],
                &format!("v2:3:{policy}:allow:{:032x}", i + 1),
            );
            add(
                vec![iface_match(name, "=="), host_match("ip", "!=", &host)],
                &unknown,
            );
        }
        add(vec![iface_match(json!({"set":names}), "!=")], &unknown);
        rows.extend([json!({"rule":anchor}), json!({"rule":terminal()})]);
        let selector = "ct state new ip saddr 10.0.0.1 ip daddr 10.0.0.2";
        let mut compiler = vec![];
        for (i, name) in names.iter().enumerate() {
            let suffix = format!("iifname {} ip saddr", nft_quote(name));
            let host = format!("10.0.0.{}", i + 1);
            compiler.push(CAPTURE.log_rule_with_endpoint(
                "forward",
                &format!("{selector} {suffix} {host}"),
                &policy,
                "allow",
                Some(&format!("{:032x}", i + 1)),
            ));
            compiler.push(CAPTURE.log_rule(
                "forward",
                &format!("{selector} {suffix} != {host}"),
                &policy,
                "allow",
            ));
        }
        compiler.push(CAPTURE.log_rule(
            "forward",
            &format!(
                "{selector} iifname != {{ {}, {} }}",
                nft_quote(names[0]),
                nft_quote(names[1])
            ),
            &policy,
            "allow",
        ));
        compiler.push(format!(
            "add rule inet vnet forward {selector} counter accept"
        ));
        compiler.push(CAPTURE.log_rule("forward", "ct state new", ZERO_ID, "deny"));
        let script = compiler.join("\n");
        let ready = |observed: &[Value]| {
            edits(observed, Some((&script, CAPTURE))).is_ok_and(|commands| commands.is_empty())
        };
        assert!(ready(&rows));
        let mut swapped = rows.clone();
        let first = swapped[0]["rule"]["expr"][5].clone();
        swapped[0]["rule"]["expr"][5] = swapped[2]["rule"]["expr"][5].clone();
        swapped[2]["rule"]["expr"][5] = first;
        assert!(!ready(&swapped));
        let mut shortened = rows.clone();
        shortened.drain(0..2);
        shortened[2]["rule"]["expr"][3] = iface_match(names[1], "!=");
        assert!(!ready(&shortened));
        shortened.drain(0..2);
        shortened[0]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .remove(3);
        assert!(!ready(&shortened));
        for i in 0..5 {
            let mut missing = rows.clone();
            missing.remove(i);
            assert!(!ready(&missing));
        }
        let mut changed = rows.clone();
        changed.swap(0, 1);
        assert!(!ready(&changed));
        let mut changed = rows.clone();
        changed[1]["rule"]["expr"][4]["match"]["right"] = json!("10.0.0.9");
        assert!(!ready(&changed));
        let mut changed = rows.clone();
        changed[0]["rule"]["expr"][1]["match"]["right"] = json!("10.0.0.9");
        assert!(!ready(&changed));
        let mut changed = rows.clone();
        changed[4]["rule"]["expr"][3]["match"]["right"] = json!({"set":[names[1],names[0]]});
        assert!(ready(&changed));
        assert!(same_expressions(
            &changed[4]["rule"]["expr"],
            &rows[4]["rule"]["expr"]
        ));
        let mut changed = rows.clone();
        changed[4]["rule"]["expr"][3]["match"]["right"] = json!({"set":[names[1],names[1]]});
        assert!(!ready(&changed));
        // This last malformed statement is enforcement. Cleanup removes only
        // the other four recognized rows and the terminal observer by handle.
        let commands: Value = serde_json::from_str(&edits(&changed, None).unwrap()).unwrap();
        let removed: Vec<_> = commands["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["delete"]["rule"]["handle"].as_u64().unwrap())
            .collect();
        assert_eq!(removed, [1, 2, 3, 4, 13]);
    }

    #[test]
    fn exact_endpoint_prefix_is_only_observer_metadata_on_anti_spoof_rules() {
        let mut rule = json!({"family":"inet","table":"vnet","chain":"ingress","handle":17,
            "expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"r0123456789ab"}},
                {"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"10.0.1.2"}},
                {"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"169.254.1.2"}},
                log_statement(7, &format!("v2:3:{ZERO_ID}:anti_spoof:0123456789abcdef0123456789abcdef"))]});
        assert_eq!(observer(&rule), Some(CAPTURE));
        let selectors = rule["expr"].as_array().unwrap();
        let mut anchor = rule.clone();
        anchor["expr"] = json!([
            selectors[0].clone(), selectors[1].clone(), selectors[2].clone(), {"drop":null}
        ]);
        anchor["comment"] = json!("vnet anti-spoof");
        let prefix = format!("v2:3:{ZERO_ID}:anti_spoof:0123456789abcdef0123456789abcdef");
        let script = format!(
            "add rule inet vnet ingress iifname r0123456789ab log group 7 prefix \"{prefix}\" snaplen 0 queue-threshold 1\nadd rule inet vnet ingress iifname r0123456789ab drop comment \"vnet anti-spoof\"\n"
        );
        let expected = expected_rules("ingress", &[&anchor], &script, CAPTURE).unwrap();
        assert_eq!(expected.len(), 1);
        assert_eq!(observer(&expected[0].1), Some(CAPTURE));
        for prefix in [
            format!("v2:3:{ZERO_ID}:anti_spoof:unsafe-endpoint"),
            format!("v2:3:{ZERO_ID}:anti_spoof"),
            format!("v2:3:{ZERO_ID}:anti_spoof:0123456789abcdef0123456789abcdef:extra"),
            format!("v1:3:{ZERO_ID}:anti_spoof:0123456789abcdef0123456789abcdef"),
            "v2:3:0123456789abcdef0123456789abcdef:allow:0123456789abcdef0123456789abcdef".into(),
        ] {
            rule["expr"][3] = log_statement(7, &prefix);
            assert_eq!(observer(&rule), None);
        }
    }

    #[test]
    fn only_pure_generated_observers_are_removed_or_ignored() {
        let valid = terminal();
        assert_eq!(observer(&valid), Some(CAPTURE));
        let mut rows = vec![json!({"rule":valid})];
        for (path, value) in [
            ("/family", json!("ip")),
            ("/table", json!("other")),
            ("/chain", json!("input")),
            ("/expr/0", json!({"counter":null})),
            ("/expr/0/match/right", json!("established")),
            ("/expr/1/log/group", json!(0)),
            ("/expr/1/log/snaplen", json!(80)),
            ("/expr/1/log/prefix", json!("v1:3:deadbeef:deny")),
            ("/expr/1/log/prefix", json!(format!("v1:3:{ZERO_ID}:allow"))),
        ] {
            let mut rule = valid.clone();
            *rule.pointer_mut(path).unwrap() = value;
            assert_eq!(observer(&rule), None);
            rows.push(json!({"rule":rule}));
        }
        let mut comment = valid.clone();
        comment["comment"] = json!("vnet anti-spoof");
        let mut mixed = valid.clone();
        mixed["expr"]
            .as_array_mut()
            .unwrap()
            .push(json!({"accept":null}));
        let mut side_effect = valid.clone();
        side_effect["expr"]
            .as_array_mut()
            .unwrap()
            .insert(1, json!({"counter":null}));
        for rule in [comment, mixed, side_effect] {
            assert_eq!(observer(&rule), None);
            rows.push(json!({"rule":rule}));
        }
        let cleanup: Value = serde_json::from_str(&edits(&rows, None).unwrap()).unwrap();
        assert_eq!(
            cleanup,
            json!({"nftables":[{"delete":{"rule":{"family":"inet","table":"vnet","chain":"forward","handle":13}}}]})
        );
        let normalized: Vec<Value> =
            serde_json::from_slice(&enforcement_policy(rows.clone()).unwrap()).unwrap();
        assert_eq!(normalized.len(), rows.len() - 1);
        rows[0]["rule"]["handle"] = Value::Null;
        assert!(edits(&rows, None).is_err());
    }

    #[test]
    fn recognizes_only_rate_limited_reply_deny_observers() {
        let selector = vec![
            json!({"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"established"}}),
            json!({"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}}),
            json!({"match":{"op":"==","left":{"ct":{"key":"ip saddr","dir":"original"}},"right":{"prefix":{"addr":"10.1.0.0","len":16}}}}),
            json!({"match":{"op":"==","left":{"ct":{"key":"ip daddr","dir":"original"}},"right":{"prefix":{"addr":"10.2.0.0","len":16}}}}),
            json!({"match":{"op":"==","left":{"ct":{"key":"protocol"}},"right":"tcp"}}),
            json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":{"set":[443,8443]}}}),
        ];
        let mut expr = selector.clone();
        expr.push(json!({"limit":{"rate":10,"burst":50,"per":"second"}}));
        expr.push(log_statement(
            7,
            "v1:3:0123456789abcdef0123456789abcdef:reply_denied",
        ));
        let rule =
            json!({"family":"inet","table":"vnet","chain":"forward","handle":13,"expr":expr});
        assert_eq!(observer(&rule), Some(CAPTURE));

        let ipv6 = json!({"family":"inet","table":"vnet","chain":"forward","expr":[
            {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"established"}},
            {"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},
            {"match":{"op":"==","left":{"ct":{"key":"ip6 saddr","dir":"original"}},"right":{"prefix":{"addr":"fd10:1::","len":64}}}},
            {"match":{"op":"==","left":{"ct":{"key":"ip6 daddr","dir":"original"}},"right":{"prefix":{"addr":"fd10:2::","len":64}}}},
            {"match":{"op":"==","left":{"ct":{"key":"protocol"}},"right":"tcp"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":8443}},
            {"limit":{"rate":10,"burst":50,"per":"second"}},
            {"log":{"prefix":"v1:3:fedcba9876543210fedcba9876543210:reply_denied","group":7,"snaplen":0,"queue-threshold":1}}
        ]});
        assert_eq!(observer(&ipv6), Some(CAPTURE));

        let mut anchor = selector;
        anchor.push(json!({"counter":null}));
        anchor.push(json!({"drop":null}));
        assert_eq!(
            anchor_selector(
                "forward",
                &json!({"family":"inet","table":"vnet","chain":"forward","expr":anchor})
            ),
            Some((
                "reply_denied",
                rule["expr"].as_array().unwrap()[..6].to_vec()
            ))
        );

        let mut unbounded = rule.clone();
        unbounded["expr"][6]["limit"]["rate"] = json!(1000);
        assert_eq!(observer(&unbounded), None);
        let mut invalid_direction = rule;
        invalid_direction["expr"][1]["match"]["right"] = json!("original");
        assert_eq!(observer(&invalid_direction), None);
    }

    #[test]
    fn stateless_fingerprint_normalizes_metadata_handles_and_observers_only() {
        let original = vec![
            json!({"metainfo":{"version":"1.0.6"}}),
            json!({"table":{"family":"inet","name":"vnet","handle":1}}),
            json!({"chain":{"name":"forward","policy":"drop","handle":2}}),
            json!({"rule":{"chain":"forward","handle":3,"expr":[{"drop":null}]}}),
        ];
        let fingerprint =
            |rows| policy_fingerprint(b"1\n1\n", &enforcement_policy(rows).unwrap()).unwrap();
        let before = fingerprint(original.clone());
        let mut after = original;
        after[0]["metainfo"]["version"] = json!("1.1");
        for (row, key) in after.iter_mut().skip(1).zip(["table", "chain", "rule"]) {
            row[key]["handle"] = json!(20);
        }
        after.push(json!({"rule":terminal()}));
        assert_eq!(before, fingerprint(after.clone()));
        after[3]["rule"]["expr"] = json!([{"accept":null}]);
        assert_ne!(before, fingerprint(after));
    }
}
