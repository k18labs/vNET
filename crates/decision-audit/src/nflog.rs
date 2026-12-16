//! Strict NFLOG v1 parsing and bounded handoff primitives.
//!
//! NFLOG payload bytes, addresses, and ports are never copied into parsed
//! events. The current dataplane uses `snaplen 0`, so transport protocol is
//! unavailable and is reported as `Other` rather than inferred.
use std::collections::VecDeque;
use std::sync::Mutex;

use thiserror::Error;

use crate::{DecisionReason, Direction, PolicyId, Protocol, Verdict};

pub const MAX_NFLOG_DATAGRAM: usize = 16 * 1024;
const NFULNL_MSG_PACKET: u16 = 4 << 8;
const NFULA_PACKET_HDR: u16 = 1;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
const NLA_TYPE_MASK: u16 = 0x3fff;
const DEFAULT_DENY_ID: &str = "00000000000000000000000000000000";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
    Other,
}

/// Safe metadata decoded from one NFLOG packet notification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedDecision {
    pub group: u16,
    pub generation: u64,
    pub policy_id: PolicyId,
    pub direction: Direction,
    pub verdict: Verdict,
    pub reason: DecisionReason,
    pub family: AddressFamily,
    pub protocol: Protocol,
    /// Exact endpoint incarnation from an endpoint-specific installed rule.
    /// Packet addresses and interface indexes are never used to infer it.
    pub endpoint_id: Option<String>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ParseError {
    #[error("NFLOG datagram exceeds the configured size limit")]
    TooLarge,
    #[error("NFLOG datagram is truncated or malformed")]
    Malformed,
    #[error("NFLOG message type or version is unsupported")]
    Unsupported,
    #[error("NFLOG decision prefix is missing or invalid")]
    InvalidPrefix,
}

/// Parse one netlink datagram containing one `NFULNL_MSG_PACKET` message.
/// The parser only inspects NFLOG metadata; packet payload bytes are ignored.
pub fn parse_nflog_v1(datagram: &[u8]) -> Result<ParsedDecision, ParseError> {
    if datagram.len() > MAX_NFLOG_DATAGRAM {
        return Err(ParseError::TooLarge);
    }
    if datagram.len() < 20 {
        return Err(ParseError::Malformed);
    }
    let message_len = u32::from_ne_bytes(datagram[0..4].try_into().unwrap()) as usize;
    let message_type = u16::from_ne_bytes(datagram[4..6].try_into().unwrap());
    if message_type != NFULNL_MSG_PACKET || datagram[17] != 0 {
        return Err(ParseError::Unsupported);
    }
    if message_len < 20 || message_len != datagram.len() {
        return Err(ParseError::Malformed);
    }
    // NFGENMSG resource_id is a network-order group number.
    let group = u16::from_be_bytes([datagram[18], datagram[19]]);
    let family = match datagram[16] {
        2 => AddressFamily::Ipv4,  // AF_INET
        10 => AddressFamily::Ipv6, // AF_INET6
        _ => return Err(ParseError::Unsupported),
    };
    let mut cursor = 20usize;
    let mut prefix: Option<&[u8]> = None;
    let mut protocol = Protocol::Other;
    let mut saw_payload = false;
    while cursor < message_len {
        if message_len - cursor < 4 {
            return Err(ParseError::Malformed);
        }
        let attr_len = u16::from_ne_bytes([datagram[cursor], datagram[cursor + 1]]) as usize;
        let attr_type =
            u16::from_ne_bytes([datagram[cursor + 2], datagram[cursor + 3]]) & NLA_TYPE_MASK;
        if attr_len < 4 || attr_len > message_len - cursor {
            return Err(ParseError::Malformed);
        }
        let payload = &datagram[cursor + 4..cursor + attr_len];
        match attr_type {
            NFULA_PREFIX => {
                if prefix.is_some() || payload.is_empty() || payload.len() > 128 {
                    return Err(ParseError::Malformed);
                }
                let nul = payload
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or(ParseError::Malformed)?;
                if payload[nul + 1..].iter().any(|byte| *byte != 0) {
                    return Err(ParseError::Malformed);
                }
                prefix = Some(&payload[..nul]);
            }
            NFULA_PACKET_HDR => {
                if payload.len() != 4 {
                    return Err(ParseError::Malformed);
                }
            }
            // Inspect only the fixed IP protocol field. Packet bytes are never
            // copied or retained; with snaplen 0 this remains `Other`.
            NFULA_PAYLOAD => {
                if saw_payload {
                    return Err(ParseError::Malformed);
                }
                saw_payload = true;
                protocol = parse_ip_protocol(family, payload);
            }
            _ => {}
        }
        let aligned_len = (attr_len + 3) & !3;
        if aligned_len > message_len - cursor {
            if cursor + attr_len == message_len {
                cursor = message_len;
            } else {
                return Err(ParseError::Malformed);
            }
        } else {
            cursor += aligned_len;
        }
    }
    let prefix = prefix.ok_or(ParseError::InvalidPrefix)?;
    let prefix = std::str::from_utf8(prefix).map_err(|_| ParseError::InvalidPrefix)?;
    let mut fields = prefix.split(':');
    let version = fields.next().ok_or(ParseError::InvalidPrefix)?;
    if !matches!(version, "v1" | "v2") {
        return Err(ParseError::InvalidPrefix);
    }
    let generation = fields
        .next()
        .filter(|value| {
            !value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit())
        })
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|generation| *generation > 0)
        .ok_or(ParseError::InvalidPrefix)?;
    let policy_id = PolicyId::new(fields.next().ok_or(ParseError::InvalidPrefix)?)
        .map_err(|_| ParseError::InvalidPrefix)?;
    let (verdict, reason, direction) = match fields.next() {
        Some("allow") => (Verdict::Allow, DecisionReason::Policy, Direction::Forward),
        Some("reply_denied") if policy_id.as_str() != DEFAULT_DENY_ID => (
            Verdict::Deny,
            DecisionReason::ReplyDenied,
            Direction::Forward,
        ),
        Some("deny") if policy_id.as_str() == DEFAULT_DENY_ID => (
            Verdict::Deny,
            DecisionReason::DefaultDeny,
            Direction::Forward,
        ),
        Some("deny") => (Verdict::Deny, DecisionReason::Policy, Direction::Forward),
        Some("anti_spoof") if policy_id.as_str() == DEFAULT_DENY_ID => {
            (Verdict::Deny, DecisionReason::AntiSpoof, Direction::Ingress)
        }
        _ => return Err(ParseError::InvalidPrefix),
    };
    let endpoint_id = if version == "v2" {
        let id = fields.next().ok_or(ParseError::InvalidPrefix)?;
        if reason == DecisionReason::DefaultDeny
            || (reason == DecisionReason::Policy && policy_id.as_str() == DEFAULT_DENY_ID)
            || id.len() != 32
            || !id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ParseError::InvalidPrefix);
        }
        Some(id.to_owned())
    } else {
        None
    };
    if fields.next().is_some() {
        return Err(ParseError::InvalidPrefix);
    }
    Ok(ParsedDecision {
        group,
        generation,
        policy_id,
        direction,
        verdict,
        reason,
        family,
        protocol,
        endpoint_id,
    })
}

fn parse_ip_protocol(family: AddressFamily, bytes: &[u8]) -> Protocol {
    match family {
        AddressFamily::Ipv4 if bytes.len() >= 20 && bytes[0] >> 4 == 4 => {
            protocol_from_number(bytes[9], false)
        }
        AddressFamily::Ipv6 if bytes.len() >= 40 && bytes[0] >> 4 == 6 => {
            protocol_from_number(bytes[6], true)
        }
        _ => Protocol::Other,
    }
}

fn protocol_from_number(value: u8, ipv6: bool) -> Protocol {
    match value {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        1 if !ipv6 => Protocol::Icmp,
        58 if ipv6 => Protocol::Icmpv6,
        _ => Protocol::Other,
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QueueHealth {
    pub queued: usize,
    pub accepted: u64,
    pub dropped: u64,
}

/// Small bounded queue for decoupling NFLOG receive from SQLite writes.
/// A full queue rejects the event immediately and increments `dropped`.
pub struct BoundedDecisionQueue {
    capacity: usize,
    state: Mutex<QueueState>,
}
struct QueueState {
    items: VecDeque<ParsedDecision>,
    accepted: u64,
    dropped: u64,
}
impl BoundedDecisionQueue {
    pub fn new(capacity: usize) -> Result<Self, ParseError> {
        if capacity == 0 || capacity > 65_536 {
            return Err(ParseError::TooLarge);
        }
        Ok(Self {
            capacity,
            state: Mutex::new(QueueState {
                items: VecDeque::with_capacity(capacity),
                accepted: 0,
                dropped: 0,
            }),
        })
    }
    pub fn try_push(&self, event: ParsedDecision) -> Result<(), ParsedDecision> {
        let mut state = self.state.lock().expect("NFLOG queue mutex poisoned");
        if state.items.len() == self.capacity {
            state.dropped = state.dropped.saturating_add(1);
            return Err(event);
        }
        state.items.push_back(event);
        state.accepted = state.accepted.saturating_add(1);
        Ok(())
    }
    pub fn pop(&self) -> Option<ParsedDecision> {
        self.state
            .lock()
            .expect("NFLOG queue mutex poisoned")
            .items
            .pop_front()
    }
    pub fn health(&self) -> QueueHealth {
        let state = self.state.lock().expect("NFLOG queue mutex poisoned");
        QueueHealth {
            queued: state.items.len(),
            accepted: state.accepted,
            dropped: state.dropped,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, payload: &[u8], out: &mut Vec<u8>) {
        let len = 4 + payload.len();
        out.extend_from_slice(&(len as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    fn datagram(prefix: &str, ether_type: u16, packet_payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 20];
        bytes[4..6].copy_from_slice(&NFULNL_MSG_PACKET.to_ne_bytes());
        bytes[16] = if ether_type == 0x86dd { 10 } else { 2 }; // AF_INET/AF_INET6
        bytes[17] = 0; // NFNETLINK_V0
        bytes[18..20].copy_from_slice(&42u16.to_be_bytes());
        let mut packet_hdr = Vec::from(ether_type.to_be_bytes());
        packet_hdr.extend_from_slice(&[0, 0]);
        attr(NFULA_PACKET_HDR, &packet_hdr, &mut bytes);
        let mut prefix_nul = prefix.as_bytes().to_vec();
        prefix_nul.push(0);
        attr(NFULA_PREFIX, &prefix_nul, &mut bytes);
        if !packet_payload.is_empty() {
            attr(NFULA_PAYLOAD, packet_payload, &mut bytes);
        }
        let len = bytes.len() as u32;
        bytes[0..4].copy_from_slice(&len.to_ne_bytes());
        bytes
    }

    #[test]
    fn kernel_attribute_ids_match_nfnetlink_log_uapi() {
        assert_eq!(NFULA_PAYLOAD, 9);
        assert_eq!(NFULA_PREFIX, 10);
    }

    #[test]
    fn parses_opaque_decision_and_only_safe_metadata() {
        let mut packet = vec![0u8; 64];
        packet[..4].copy_from_slice(&[10, 1, 2, 3]);
        let parsed = parse_nflog_v1(&datagram(
            "v1:19:0123456789abcdef0123456789abcdef:allow",
            0x0800,
            &packet,
        ))
        .unwrap();
        assert_eq!(parsed.group, 42);
        assert_eq!(parsed.generation, 19);
        assert_eq!(
            parsed.policy_id.as_str(),
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(parsed.family, AddressFamily::Ipv4);
        assert_eq!(parsed.protocol, Protocol::Other);
        let serialized = format!("{parsed:?}");
        assert!(!serialized.contains("10.1.2.3"));
        assert!(!serialized.contains("payload"));
    }

    #[test]
    fn distinguishes_ipv6_and_terminal_default_deny() {
        let parsed = parse_nflog_v1(&datagram(
            "v1:9:00000000000000000000000000000000:deny",
            0x86dd,
            &[],
        ))
        .unwrap();
        assert_eq!(parsed.family, AddressFamily::Ipv6);
        assert_eq!(parsed.reason, DecisionReason::DefaultDeny);
        assert_eq!(parsed.verdict, Verdict::Deny);
    }

    #[test]
    fn parses_anti_spoof_decisions_as_ingress_denies() {
        let parsed = parse_nflog_v1(&datagram(
            "v1:9:00000000000000000000000000000000:anti_spoof",
            0x0800,
            &[],
        ))
        .unwrap();
        assert_eq!(parsed.reason, DecisionReason::AntiSpoof);
        assert_eq!(parsed.verdict, Verdict::Deny);
        assert_eq!(parsed.direction, crate::Direction::Ingress);
    }

    #[test]
    fn parses_versioned_exact_endpoint_anti_spoof_identity() {
        for ether_type in [0x0800, 0x86dd] {
            let parsed = parse_nflog_v1(&datagram(
                "v2:9:00000000000000000000000000000000:anti_spoof:0123456789abcdef0123456789abcdef",
                ether_type,
                &[],
            ));
            let parsed = parsed.unwrap();
            assert_eq!(
                parsed.endpoint_id.as_deref(),
                Some("0123456789abcdef0123456789abcdef")
            );
            assert_eq!(parsed.reason, DecisionReason::AntiSpoof);
            assert_eq!(parsed.direction, Direction::Ingress);
        }
    }

    #[test]
    fn parses_exact_selected_endpoint_flow_decisions_without_packet_data() {
        for decision in ["allow", "deny", "reply_denied"] {
            for family in [0x0800, 0x86dd] {
                let parsed = parse_nflog_v1(&datagram(
                    &format!(
                        "v2:12:0123456789abcdef0123456789abcdef:{decision}:fedcba9876543210fedcba9876543210"
                    ),
                    family,
                    &[],
                ));
                assert!(parsed.is_ok(), "{decision}: {parsed:?}");
            }
        }
    }

    #[test]
    fn endpoint_prefix_rejects_nonopaque_or_ambiguous_identity() {
        for prefix in [
            "v2:9:00000000000000000000000000000000:anti_spoof",
            "v2:9:00000000000000000000000000000000:anti_spoof:10.0.0.2",
            "v2:9:00000000000000000000000000000000:anti_spoof:ABCDEF0123456789abcdef0123456789ab",
            "v2:9:00000000000000000000000000000000:anti_spoof:0123456789abcdef0123456789abcdef:extra",
            "v1:9:00000000000000000000000000000000:anti_spoof:0123456789abcdef0123456789abcdef",
            "v2:9:00000000000000000000000000000000:deny:0123456789abcdef0123456789abcdef",
            "v2:9:00000000000000000000000000000000:allow:0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(
                parse_nflog_v1(&datagram(prefix, 0x0800, &[])),
                Err(ParseError::InvalidPrefix),
                "{prefix}"
            );
        }
    }

    #[test]
    fn parses_explicit_reply_denies_with_policy_identity() {
        for (ether_type, family) in [(0x0800, AddressFamily::Ipv4), (0x86dd, AddressFamily::Ipv6)] {
            let parsed = parse_nflog_v1(&datagram(
                "v1:9:0123456789abcdef0123456789abcdef:reply_denied",
                ether_type,
                &[],
            ))
            .unwrap();
            assert_eq!(
                parsed.policy_id.as_str(),
                "0123456789abcdef0123456789abcdef"
            );
            assert_eq!(parsed.reason, DecisionReason::ReplyDenied);
            assert_eq!(parsed.verdict, Verdict::Deny);
            assert_eq!(parsed.direction, Direction::Forward);
            assert_eq!(parsed.family, family);
        }
    }

    #[test]
    fn extracts_only_ip_family_and_protocol_numbers_when_snaplen_allows() {
        let mut ipv4 = vec![0u8; 20];
        ipv4[0] = 0x45;
        ipv4[9] = 6;
        let parsed = parse_nflog_v1(&datagram(
            "v1:9:0123456789abcdef0123456789abcdef:allow",
            0x0800,
            &ipv4,
        ))
        .unwrap();
        assert_eq!(parsed.family, AddressFamily::Ipv4);
        assert_eq!(parsed.protocol, Protocol::Tcp);

        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        ipv6[6] = 58;
        let parsed = parse_nflog_v1(&datagram(
            "v1:9:0123456789abcdef0123456789abcdef:deny",
            0x86dd,
            &ipv6,
        ))
        .unwrap();
        assert_eq!(parsed.family, AddressFamily::Ipv6);
        assert_eq!(parsed.protocol, Protocol::Icmpv6);
    }

    #[test]
    fn rejects_oversized_truncated_and_invalid_prefixes() {
        assert_eq!(
            parse_nflog_v1(&vec![0; MAX_NFLOG_DATAGRAM + 1]),
            Err(ParseError::TooLarge)
        );
        assert_eq!(parse_nflog_v1(&[0; 12]), Err(ParseError::Malformed));
        assert_eq!(
            parse_nflog_v1(&datagram("v1:0:bad:allow", 0x0800, &[])),
            Err(ParseError::InvalidPrefix)
        );
        let mut with_trailing_bytes =
            datagram("v1:9:0123456789abcdef0123456789abcdef:allow", 0x0800, &[]);
        with_trailing_bytes.push(0);
        assert_eq!(
            parse_nflog_v1(&with_trailing_bytes),
            Err(ParseError::Malformed)
        );
        let mut unsupported_version =
            datagram("v1:9:0123456789abcdef0123456789abcdef:allow", 0x0800, &[]);
        unsupported_version[17] = 1;
        assert_eq!(
            parse_nflog_v1(&unsupported_version),
            Err(ParseError::Unsupported)
        );
    }

    #[test]
    fn queue_capacity_and_drop_count_are_bounded() {
        let queue = BoundedDecisionQueue::new(2).unwrap();
        let event = || {
            parse_nflog_v1(&datagram(
                "v1:9:0123456789abcdef0123456789abcdef:allow",
                0x0800,
                &[],
            ))
            .unwrap()
        };
        assert!(queue.try_push(event()).is_ok());
        assert!(queue.try_push(event()).is_ok());
        assert_eq!(queue.try_push(event()).unwrap_err().generation, 9);
        assert_eq!(
            queue.health(),
            QueueHealth {
                queued: 2,
                accepted: 2,
                dropped: 1
            }
        );
        assert_eq!(queue.pop().unwrap().generation, 9);
        assert!(queue.try_push(event()).is_ok());
        assert_eq!(queue.health().queued, 2);
    }
}
