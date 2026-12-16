//! Observers are optional decorations of an already applied firewall. Always
//! inspect the existing table and submit a single rule-only nft transaction.
use super::*;
use serde_json::{Value, json};

const ZERO_ID: &str = "00000000000000000000000000000000";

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
            id != ZERO_ID && *state == new_flow() && policy_selector(selector)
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

pub(crate) fn ready(network: &str, capture: DecisionCaptureConfig) -> Result<bool, DataplaneError> {
    let rows = inventory(&router_namespace_name(network))?;
    for chain in ["ingress", "forward"] {
        let mut pending = None;
        for rule in rows
            .iter()
            .filter_map(|row| row.get("rule"))
            .filter(|rule| rule["chain"] == chain)
        {
            if let Some(config) = observer(rule) {
                if config != capture || pending.replace(rule).is_some() {
                    return Ok(false);
                }
                continue;
            }
            match (pending.take(), anchor_selector(chain, rule)) {
                (None, None) => (),
                (Some(observer), Some((decision, selector))) => {
                    let (log, actual) = observer["expr"]
                        .as_array()
                        .and_then(|expr| expr.split_last())
                        .ok_or_else(invalid)?;
                    // Reply-deny logging is sampled before its deny verdict;
                    // the rate-limit expression is intentionally absent from
                    // the enforcement anchor.
                    let actual = if decision == "reply_denied" {
                        actual
                            .strip_suffix(&[json!({"limit":{"rate":10,"burst":50,"per":"second"}})])
                    } else {
                        Some(actual)
                    };
                    if !actual.is_some_and(|actual| actual == selector)
                        || log["log"]["prefix"]
                            .as_str()
                            .is_none_or(|tag| tag.split(':').nth(3) != Some(decision))
                    {
                        return Ok(false);
                    }
                }
                _ => return Ok(false),
            }
        }
        if chain == "forward" {
            return Ok(pending
                .is_some_and(|rule| rule["expr"].as_array().is_some_and(|expr| expr.len() == 2)));
        } else if pending.is_some() {
            return Ok(false);
        }
    }
    Ok(false)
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
        if current
            .iter()
            .map(|(index, rule)| (*index, &rule["expr"]))
            .eq(expected.iter().map(|(index, rule)| (*index, &rule["expr"])))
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
    let mut pending = None;
    for line in script.lines().filter_map(|line| line.strip_prefix(&start)) {
        if let Some((_, suffix)) = line.split_once(&log) {
            let tag = suffix
                .strip_suffix("\" snaplen 0 queue-threshold 1")
                .ok_or_else(invalid)?;
            if pending.replace(tag).is_some() {
                return Err(invalid());
            }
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
        if let Some(prefix) = pending.take() {
            let (decision, mut expr) = anchor_selector(chain, anchor).ok_or_else(|| {
                DataplaneError::Authority(format!(
                    "cannot classify installed decision rule at index {index}"
                ))
            })?;
            if prefix.split(':').nth(3) != Some(decision) {
                return Err(DataplaneError::Authority(format!(
                    "decision observer tag mismatch at index {index}"
                )));
            }
            if decision == "reply_denied" {
                expr.push(json!({"limit":{"rate":10,"burst":50,"per":"second"}}));
            }
            expr.push(log_statement(capture.group, prefix));
            rules.push((
                index,
                json!({"family":"inet","table":"vnet","chain":chain,"expr":expr}),
            ));
        }
        index += 1;
    }
    if index != enforcement.len() || pending.is_some() != (chain == "forward") {
        return Err(invalid());
    }
    if let Some(prefix) = pending {
        rules.push((index, json!({"family":"inet","table":"vnet","chain":chain,"expr":[new_flow(),log_statement(capture.group,prefix)]})));
    }
    if !rules
        .iter()
        .all(|(_, rule)| observer(rule) == Some(capture))
    {
        return Err(invalid());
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
