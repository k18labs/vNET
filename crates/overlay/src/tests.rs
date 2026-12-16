#[cfg(target_os = "linux")]
mod crash_recovery;

use crate::*;
use ipnet::IpNet;
use std::{collections::BTreeSet, net::SocketAddr};

const KEY_A: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
const KEY_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

#[derive(Default)]
struct MockBackend {
    legacy_rows: BTreeSet<ObservedRoute>,
    receipt: BTreeSet<ObservedRoute>,
    fail_receipt: bool,
    conflict_after_inspect: Option<IpNet>,
    fail_peer_update: bool,
    underlay_mtu: Option<u32>,
    state: BackendState,
    operations: Vec<String>,
}
impl Backend for MockBackend {
    type Error = std::io::Error;
    fn underlay_mtu(
        &mut self,
        _: &OverlayContext,
        _: SocketAddr,
    ) -> Result<Option<u32>, Self::Error> {
        Ok(self.underlay_mtu)
    }
    fn retain_legacy_routes(
        &mut self,
        _: &OverlayContext,
        routes: &BTreeSet<ObservedRoute>,
    ) -> Result<(), Self::Error> {
        if self.fail_receipt {
            return Err(std::io::Error::other("receipt write failed"));
        }
        self.receipt.extend(routes.iter().cloned());
        Ok(())
    }
    fn inspect(&mut self, _: &OverlayContext) -> Result<BackendState, Self::Error> {
        let mut snapshot = self.state.clone();
        for row in &self.legacy_rows {
            if self.receipt.contains(row)
                || snapshot
                    .peers
                    .iter()
                    .any(|p| p.allowed_prefixes.contains(&row.prefix))
            {
                snapshot.routes.insert(row.clone());
            } else {
                snapshot.unclaimed_legacy_prefixes.insert(row.prefix);
            }
        }
        if let Some(prefix) = self.conflict_after_inspect.take() {
            self.state.reserved_prefixes.insert(prefix);
        }
        Ok(snapshot)
    }
    fn configure_interface(
        &mut self,
        _: &OverlayContext,
        key: &PrivateKey,
        port: Option<u16>,
        mtu: u32,
    ) -> Result<(), Self::Error> {
        self.operations.push("interface".into());
        self.state.interface_configured = true;
        self.state.local_public_key = Some(key.public_key());
        self.state.listen_port = port;
        self.state.mtu = Some(mtu);
        Ok(())
    }
    fn upsert_address(&mut self, _: &OverlayContext, address: IpNet) -> Result<(), Self::Error> {
        self.operations.push(format!("address+{address}"));
        self.state.local_addresses.insert(address);
        Ok(())
    }
    fn remove_address(&mut self, _: &OverlayContext, address: IpNet) -> Result<(), Self::Error> {
        self.operations.push(format!("address-{address}"));
        self.state.local_addresses.remove(&address);
        Ok(())
    }
    fn upsert_peer(&mut self, _: &OverlayContext, peer: &PeerState) -> Result<(), Self::Error> {
        self.operations.push(format!("peer+{}", peer.public_key));
        if std::mem::take(&mut self.fail_peer_update) {
            return Err(std::io::Error::other("peer update interrupted"));
        }
        self.state
            .peers
            .retain(|old| old.public_key != peer.public_key);
        self.state.peers.insert(peer.clone());
        Ok(())
    }
    fn remove_peer(&mut self, _: &OverlayContext, key: &PublicKey) -> Result<(), Self::Error> {
        self.operations.push(format!("peer-{key}"));
        self.state.peers.retain(|p| &p.public_key != key);
        Ok(())
    }
    fn upsert_route(
        &mut self,
        context: &OverlayContext,
        route: &RouteState,
    ) -> Result<(), Self::Error> {
        self.operations.push(format!("route+{}", route.prefix));
        self.state.routes.insert(mock_route(context, route.prefix));
        Ok(())
    }
    fn remove_route(
        &mut self,
        _: &OverlayContext,
        route: &ObservedRoute,
    ) -> Result<(), Self::Error> {
        self.operations.push(format!("route-{}", route.prefix));
        assert!(self.legacy_rows.remove(route) || self.state.routes.remove(route));
        self.receipt.remove(route);
        Ok(())
    }
}
fn mock_route(context: &OverlayContext, prefix: IpNet) -> ObservedRoute {
    ObservedRoute {
        prefix,
        table: context.route_table(),
        device: context.interface().clone(),
        protocol: "242".into(),
        metric: Some(4242),
        route_type: "unicast".into(),
        scope: Some(
            if matches!(prefix, IpNet::V4(_)) {
                "link"
            } else {
                "global"
            }
            .into(),
        ),
    }
}
fn peer(node: &str, key: &str, prefixes: &[&str]) -> PeerConfig {
    PeerConfig::new(
        NodeIdentity::new(node).unwrap(),
        PublicKey::parse(key).unwrap(),
        Some("192.0.2.1:51820".parse::<SocketAddr>().unwrap()),
        prefixes
            .iter()
            .map(|p| p.parse::<IpNet>().unwrap())
            .collect(),
        Some(25),
    )
    .unwrap()
}
fn config(peers: Vec<PeerConfig>) -> OverlayConfig {
    OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("vnet42").unwrap(),
            Some(NamespaceName::new("tenant-a").unwrap()),
            42,
        ),
        PrivateKey::parse(KEY_A).unwrap(),
        Some(51820),
        peers,
    )
    .unwrap()
}

#[test]
fn overlay_mtu_rejects_values_below_ipv6_minimum() {
    assert!(config(vec![]).with_mtu(1279).is_err());
    assert!(config(vec![]).with_mtu(65535).is_ok());
    assert!(config(vec![]).with_mtu(65536).is_err());
}

#[test]
fn reconcile_repairs_wireguard_mtu_drift_on_an_existing_interface() {
    let desired = config(vec![]).with_mtu(1400).unwrap();
    let mut backend = MockBackend::default();
    backend.state.interface_configured = true;
    backend.state.local_public_key = Some(PrivateKey::parse(KEY_A).unwrap().public_key());
    backend.state.listen_port = Some(51820);
    backend.state.mtu = Some(1280);

    reconcile(&mut backend, &desired).unwrap();

    assert_eq!(backend.state.mtu, Some(1400));
    assert!(
        backend
            .operations
            .iter()
            .any(|operation| operation == "interface")
    );
}

#[test]
fn reconcile_caps_wireguard_mtu_to_discovered_ipv6_underlay_path() {
    let desired = OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("vnet42").unwrap(),
            Some(NamespaceName::new("tenant-a").unwrap()),
            42,
        ),
        PrivateKey::parse(KEY_A).unwrap(),
        Some(51820),
        vec![
            PeerConfig::new(
                NodeIdentity::new("remote").unwrap(),
                PublicKey::parse(KEY_B).unwrap(),
                Some("[2001:db8::2]:51820".parse().unwrap()),
                ["fd42:1::2/128".parse().unwrap()].into(),
                None,
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_mtu(1500)
    .unwrap();
    let mut backend = MockBackend {
        underlay_mtu: Some(1380),
        ..Default::default()
    };

    reconcile(&mut backend, &desired).unwrap();

    assert_eq!(backend.state.mtu, Some(1296));
    assert!(is_applied(&mut backend, &desired).unwrap());

    // Once the kernel route returns to the 1500-byte link MTU, reconciliation
    // raises the tunnel MTU to the newly calculated safe value.
    backend.underlay_mtu = Some(1500);
    assert!(!is_applied(&mut backend, &desired).unwrap());
    reconcile(&mut backend, &desired).unwrap();
    assert_eq!(backend.state.mtu, Some(1408));
    assert!(is_applied(&mut backend, &desired).unwrap());
}

#[test]
fn applied_overlay_accepts_a_handshaken_wireguard_endpoint_roam() {
    let desired = config(vec![peer("remote", KEY_B, &["10.42.0.2/32"])]);
    let mut backend = MockBackend::default();
    reconcile(&mut backend, &desired).unwrap();

    let mut learned = backend.state.peers.iter().next().unwrap().clone();
    learned.endpoint = Some("192.0.2.2:51820".parse().unwrap());
    backend.state.peers.clear();
    backend.state.peers.insert(learned.clone());
    backend
        .state
        .latest_handshakes
        .insert(learned.public_key.clone(), Some(1_700_000_000));
    assert!(is_applied(&mut backend, &desired).unwrap());

    // An endpoint difference without a successful handshake is not an applied
    // overlay, and roaming never relaxes the peer's route authorization.
    backend.state.latest_handshakes.clear();
    assert!(!is_applied(&mut backend, &desired).unwrap());
    backend
        .state
        .latest_handshakes
        .insert(learned.public_key.clone(), Some(1_700_000_000));
    let mut unauthorized = learned;
    unauthorized.allowed_prefixes = ["10.42.0.3/32".parse().unwrap()].into();
    backend.state.peers.clear();
    backend.state.peers.insert(unauthorized);
    assert!(!is_applied(&mut backend, &desired).unwrap());
}

#[test]
fn reconcile_caps_wireguard_mtu_to_discovered_ipv4_underlay_path() {
    let desired = config(vec![peer("remote", KEY_B, &["10.42.0.2/32"])])
        .with_mtu(1500)
        .unwrap();
    let mut backend = MockBackend {
        underlay_mtu: Some(1380),
        ..Default::default()
    };

    reconcile(&mut backend, &desired).unwrap();

    assert_eq!(backend.state.mtu, Some(1312));
}

#[test]
fn final_local_addresses_respect_workload_hosts_and_subnets() {
    for (address, protected) in [
        ("10.0.1.2/32", "10.0.1.2/32"),
        ("10.0.1.1/24", "10.0.1.2/32"),
        ("fd00::1/64", "fd00::/48"),
    ] {
        let desired = config(vec![])
            .with_local_addresses([address.parse().unwrap()].into())
            .unwrap();
        let mut b = MockBackend::default();
        b.state.reserved_prefixes.insert(protected.parse().unwrap());
        assert!(matches!(
            reconcile(&mut b, &desired),
            Err(ReconcileError::RouteConflict(_))
        ));
        assert!(b.operations.is_empty());
    }
}

#[test]
fn final_local_address_protects_other_kernel_tables() {
    let desired = config(vec![])
        .with_local_addresses(["10.1.2.1/24".parse().unwrap()].into())
        .unwrap();
    let mut b = MockBackend::default();
    b.state
        .local_addresses
        .insert("10.1.2.2/24".parse().unwrap());
    for row in [
        r#"{"dst":"10.1.2.0/24","table":"main","dev":"vnet42","protocol":"kernel","scope":"link","metric":77,"prefsrc":"10.1.2.2"}"#,
        r#"{"dst":"10.1.2.2","table":"local","dev":"vnet42","protocol":"kernel","type":"prohibit"}"#,
    ] {
        b.state.address_reservations.clear();
        crate::backend::inspect_routes(
            &format!("[{row}]"),
            &desired.context,
            "0.0.0.0/0",
            &BTreeSet::new(),
            &BTreeSet::new(),
            &mut b.state,
        )
        .unwrap();
        assert!(
            matches!(
                reconcile(&mut b, &desired),
                Err(ReconcileError::RouteConflict(_))
            ),
            "{row}"
        );
        assert!(b.operations.is_empty());
    }
}

#[test]
fn final_revocation_survives_conflicting_route() {
    let old = config(vec![peer("old", KEY_B, &["10.0.0.1/32"])]);
    let mut b = MockBackend::default();
    reconcile(&mut b, &old).unwrap();
    let desired = config(vec![peer("new", KEY_A, &["10.1.0.0/24"])]);
    b.state
        .reserved_prefixes
        .insert("10.1.0.2/32".parse().unwrap());
    let routes = b.state.routes.clone();
    assert!(reconcile(&mut b, &desired).is_err());
    assert!(b.state.peers.is_empty());
    assert_eq!(b.state.routes, routes);
}

#[test]
fn final_install_rechecks_overlaps() {
    let desired = config(vec![peer("new", KEY_A, &["10.1.0.0/24"])]);
    let mut b = MockBackend {
        conflict_after_inspect: Some("10.1.0.3/32".parse().unwrap()),
        ..Default::default()
    };
    assert!(reconcile(&mut b, &desired).is_err());
    assert!(b.state.routes.is_empty());
}

#[test]
fn legacy_revoke_retries_after_conflict_and_stops_on_receipt_failure() {
    let old = config(vec![peer("old", KEY_B, &["10.0.0.1/32"])]);
    let desired = config(vec![peer("new", KEY_A, &["10.1.0.0/24"])]);
    for fail_receipt in [false, true] {
        let mut b = MockBackend::default();
        reconcile(&mut b, &old).unwrap();
        let mut row = b.state.routes.pop_first().unwrap();
        row.protocol = "3".into();
        row.metric = None;
        b.legacy_rows.insert(row);
        b.state
            .reserved_prefixes
            .insert("10.1.0.2/32".parse().unwrap());
        b.fail_receipt = fail_receipt;
        let error = reconcile(&mut b, &desired).unwrap_err();
        if fail_receipt {
            assert!(matches!(error, ReconcileError::Backend(_)));
            assert_eq!(b.state.peers.len(), 1);
            assert_eq!(b.legacy_rows.len(), 1);
        } else {
            assert!(matches!(error, ReconcileError::RouteConflict(_)));
            assert!(b.state.peers.is_empty());
            assert_eq!(b.legacy_rows.len(), 1);
            b.state.reserved_prefixes.clear();
            reconcile(&mut b, &desired).unwrap();
            assert!(
                b.legacy_rows.is_empty(),
                "retry orphaned a previously owned route"
            );
            assert!(b.receipt.is_empty());
        }
    }
}

#[test]
fn final_delete_selector_equivalence() {
    let mut mismatches = Vec::new();
    for (dst, default, extra, ambiguous) in [
        (
            "fd00::/64",
            "::/0",
            serde_json::json!({"protocol":99,"nexthops":[{"dev":"other"},{"dev":"vnet42"}]}),
            true,
        ),
        (
            "fd00::/64",
            "::/0",
            serde_json::json!({"from":"fd01::/64","dev":"vnet42"}),
            false,
        ),
        (
            "10.0.0.0/24",
            "0.0.0.0/0",
            serde_json::json!({"tos":"0x10","dev":"vnet42"}),
            false,
        ),
        (
            "10.0.0.0/24",
            "0.0.0.0/0",
            serde_json::json!({"nhid":7,"dev":"vnet42"}),
            false,
        ),
        (
            "10.0.0.0/24",
            "0.0.0.0/0",
            serde_json::json!({"nexthops":[{"dev":"other"},{"dev":"vnet42"}]}),
            false,
        ),
    ] {
        let direct = serde_json::json!({"dst":dst,"scope":if default=="::/0" {"global"} else {"link"},"dev":"vnet42","protocol":242,"metric":4242,"table":42});
        let mut foreign = direct.clone();
        foreign.as_object_mut().unwrap().remove("dev");
        foreign
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let mut state = BackendState::default();
        crate::backend::inspect_routes(
            &serde_json::json!([direct, foreign]).to_string(),
            &config(vec![]).context,
            default,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &mut state,
        )
        .unwrap();
        if state.ambiguous_routes.is_empty() == ambiguous {
            mismatches.push(extra);
        }
        assert!(state.reserved_prefixes.contains(&dst.parse().unwrap()));
    }
    assert!(
        mismatches.is_empty(),
        "mismatched deletion selectors: {mismatches:?}"
    );
}

#[test]
fn keys_require_canonical_base64_encoding_of_exactly_32_bytes() {
    assert!(PublicKey::parse(KEY_A).is_ok());
    assert!(matches!(
        PublicKey::parse("not-base64"),
        Err(ConfigError::InvalidKey)
    ));
    assert!(matches!(
        PublicKey::parse("YQ=="),
        Err(ConfigError::InvalidKey)
    ));
    assert!(matches!(
        PublicKey::parse(&KEY_A[..43]),
        Err(ConfigError::InvalidKey)
    ));
}

#[test]
fn interface_and_peer_inputs_are_validated() {
    assert!(InterfaceName::new("wg-ok_1").is_ok());
    assert!(InterfaceName::new("bad/name").is_err());
    assert!(InterfaceName::new("1234567890123456").is_err());
    assert!(NodeIdentity::new("  ").is_err());
    assert!(
        PeerConfig::new(
            NodeIdentity::new("node").unwrap(),
            PublicKey::parse(KEY_A).unwrap(),
            None,
            BTreeSet::new(),
            None
        )
        .is_err()
    );
}

#[test]
fn a_node_cannot_add_its_own_tunnel_key_as_a_remote_peer() {
    let key = PrivateKey::parse(KEY_A).unwrap();
    let peer = PeerConfig::new(
        NodeIdentity::new("self").unwrap(),
        key.public_key(),
        None,
        ["10.1.0.0/24".parse().unwrap()].into(),
        None,
    )
    .unwrap();
    let config = OverlayConfig::new(
        OverlayContext::new(InterfaceName::new("wg-self").unwrap(), None, 254),
        key,
        None,
        vec![peer],
    );
    assert!(matches!(config, Err(ConfigError::SelfPeer)));
}

#[test]
fn duplicate_and_overlapping_ownership_is_rejected() {
    let overlap = OverlayConfig::new(
        OverlayContext::new(InterfaceName::new("vnet42").unwrap(), None, 42),
        PrivateKey::parse(KEY_A).unwrap(),
        None,
        vec![
            peer("a", KEY_A, &["10.0.0.0/24"]),
            peer("b", KEY_B, &["10.0.0.128/25"]),
        ],
    );
    assert!(matches!(overlap, Err(ConfigError::PrefixConflict { .. })));
    let duplicate = OverlayConfig::new(
        OverlayContext::new(InterfaceName::new("vnet42").unwrap(), None, 42),
        PrivateKey::parse(KEY_A).unwrap(),
        None,
        vec![
            peer("a", KEY_A, &["10.0.0.0/24"]),
            peer("b", KEY_A, &["10.1.0.0/24"]),
        ],
    );
    assert!(matches!(duplicate, Err(ConfigError::DuplicatePublicKey)));
}

#[test]
fn overlapping_prefixes_are_allowed_in_independent_contexts() {
    let a = config(vec![peer("a", KEY_A, &["10.0.0.0/24"])]);
    let b = OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("vnet43").unwrap(),
            Some(NamespaceName::new("tenant-b").unwrap()),
            43,
        ),
        PrivateKey::parse(KEY_B).unwrap(),
        None,
        vec![peer("b", KEY_B, &["10.0.0.0/24"])],
    );
    assert_eq!(a.peers().len(), 1);
    assert!(b.is_ok());
}

#[test]
fn tunnel_health_requires_recent_handshake_after_initial_grace() {
    let desired = config(vec![peer("remote", KEY_B, &["10.1.0.0/24"])]);
    let key = PublicKey::parse(KEY_B).unwrap();
    let mut backend = MockBackend::default();
    backend.state.latest_handshakes.insert(key.clone(), None);
    let timeout = std::time::Duration::from_secs(180);
    assert!(
        tunnel_healthy(
            &mut backend,
            &desired,
            std::time::Duration::ZERO,
            1_000,
            timeout
        )
        .unwrap()
    );
    assert!(!tunnel_healthy(&mut backend, &desired, timeout, 1_000, timeout).unwrap());

    backend.state.latest_handshakes.insert(key, Some(950));
    assert!(tunnel_healthy(&mut backend, &desired, timeout, 1_000, timeout).unwrap());
    backend
        .state
        .latest_handshakes
        .insert(PublicKey::parse(KEY_B).unwrap(), Some(819));
    assert!(!tunnel_healthy(&mut backend, &desired, timeout, 1_000, timeout).unwrap());
}

#[test]
fn reconcile_removes_stale_state_before_installing_authorized_route() {
    let desired = config(vec![peer("new", KEY_A, &["10.1.0.0/24"])]);
    let stale_peer = PeerState {
        public_key: PublicKey::parse(KEY_B).unwrap(),
        endpoint: None,
        allowed_prefixes: ["10.2.0.0/24".parse().unwrap()].into(),
        persistent_keepalive: None,
    };
    let stale_route = mock_route(&desired.context, "10.2.0.0/24".parse().unwrap());
    let mut backend = MockBackend {
        state: BackendState {
            interface_configured: false,
            local_public_key: None,
            listen_port: None,
            local_addresses: BTreeSet::new(),
            peers: [stale_peer].into(),
            routes: [stale_route].into(),
            ..Default::default()
        },
        operations: Vec::new(),
        ..Default::default()
    };
    reconcile(&mut backend, &desired).unwrap();
    assert!(backend.operations[0].starts_with("peer-"));
    assert!(backend.operations[1].starts_with("route-"));
    assert_eq!(
        backend.state.routes,
        [mock_route(&desired.context, "10.1.0.0/24".parse().unwrap())].into()
    );
}

#[test]
fn failed_endpoint_update_retains_current_peer_and_retries_in_place() {
    let mut desired = config(vec![peer("node", KEY_A, &["10.1.0.0/24"])]);
    let mut backend = MockBackend::default();
    reconcile(&mut backend, &desired).unwrap();
    let before = backend.state.clone();
    desired.peers[0].endpoint = Some("192.0.2.2:51820".parse().unwrap());
    backend.operations.clear();
    backend.fail_peer_update = true;
    assert!(reconcile(&mut backend, &desired).is_err());
    assert_eq!(backend.state, before);
    reconcile(&mut backend, &desired).unwrap();
    assert_eq!(
        backend.operations,
        [format!("peer+{KEY_A}"), format!("peer+{KEY_A}")]
    );
    assert_eq!(
        backend.state.peers.first().unwrap().endpoint,
        desired.peers[0].endpoint
    );
}

#[test]
fn conflicting_workload_destination_stops_before_any_backend_mutation() {
    let desired = config(vec![peer("node", KEY_A, &["10.1.0.2/32"])]);
    let mut backend = MockBackend::default();
    backend
        .state
        .reserved_prefixes
        .insert("10.1.0.2/32".parse().unwrap());
    let before = backend.state.clone();
    assert!(reconcile(&mut backend, &desired).is_err());
    assert_eq!(backend.state, before);
    assert!(backend.operations.is_empty());
}

#[test]
fn route_ownership_rejects_either_direction_of_protected_overlap() {
    for (protected, remote) in [
        ("10.1.0.2/32", "10.1.0.0/24"),
        ("10.1.0.0/24", "10.1.0.2/32"),
    ] {
        let desired = config(vec![peer("remote", KEY_A, &[remote])]);
        let mut backend = MockBackend::default();
        backend
            .state
            .reserved_prefixes
            .insert(protected.parse().unwrap());
        assert!(
            matches!(
                reconcile(&mut backend, &desired),
                Err(ReconcileError::RouteConflict(_))
            ),
            "{protected} vs {remote}"
        );
        assert!(backend.operations.is_empty());
    }
}

fn check_tunnel_host(table: u32, local: &str, remote: &str, allowed: bool) {
    let mut desired = config(vec![peer("remote", KEY_A, &[remote])])
        .with_local_addresses([local.parse().unwrap()].into())
        .unwrap();
    desired.context = OverlayContext::new(InterfaceName::new("vnet42").unwrap(), None, table);
    let mut backend = MockBackend::default();
    backend.state.local_addresses = desired.local_addresses.clone();
    let result = reconcile(&mut backend, &desired);
    if allowed {
        result.unwrap();
        assert!(backend.operations.contains(&format!("route+{remote}")));
    } else {
        assert!(
            matches!(result, Err(ReconcileError::RouteConflict(_))),
            "{local} vs {remote} in {table}"
        );
        assert!(backend.operations.is_empty());
    }
}

#[test]
fn route_ownership_protects_ipv4_tunnel_host_on_shared_subnet() {
    check_tunnel_host(254, "10.0.0.1/24", "10.0.0.2/32", true);
    check_tunnel_host(254, "10.0.0.1/24", "10.0.0.1/32", false);
    check_tunnel_host(254, "10.0.0.1/24", "10.0.0.0/16", false);
}

#[test]
fn route_ownership_protects_ipv6_tunnel_host_on_shared_subnet() {
    check_tunnel_host(254, "fd00::1/64", "fd00::2/128", true);
    check_tunnel_host(254, "fd00::1/64", "fd00::1/128", false);
    check_tunnel_host(254, "fd00::1/64", "fd00::/48", false);
}

#[test]
fn route_ownership_protects_hosts_in_independent_tables() {
    check_tunnel_host(42, "10.0.0.1/24", "10.0.0.1/32", false);
    check_tunnel_host(43, "10.0.1.1/24", "10.0.0.1/32", true);
}

#[test]
fn route_inspection_accepts_named_and_numeric_connected_and_managed_rows() {
    let mut desired = config(vec![peer("remote", KEY_A, &["10.0.0.2/32", "fd00::2/128"])])
        .with_local_addresses(
            [
                "10.0.0.1/24".parse().unwrap(),
                "fd00::1/64".parse().unwrap(),
            ]
            .into(),
        )
        .unwrap();
    desired.context = OverlayContext::new(InterfaceName::new("vnet42").unwrap(), None, 254);
    let mut backend = MockBackend::default();
    backend.state.local_addresses = desired.local_addresses.clone();
    for (default, rows) in [
        (
            "0.0.0.0/0",
            r#"[
            {"dst":"10.0.0.0/24","dev":"vnet42","protocol":"kernel","scope":"link","prefsrc":"10.0.0.1","flags":[]},
            {"dst":"10.0.0.2","dev":"vnet42","table":"main","protocol":"242","scope":"link","metric":4242,"flags":[]},
            {"dst":"default","gateway":"192.0.2.1","dev":"eth0","flags":[]},
            {"dst":"10.0.0.2","dev":"foreign","table":42,"protocol":"static"}
        ]"#,
        ),
        (
            "::/0",
            r#"[
            {"dst":"fd00::/64","dev":"vnet42","protocol":"kernel","metric":256,"flags":[],"pref":"medium"},
            {"dst":"fd00::2","dev":"vnet42","type":1,"protocol":242,"scope":0,"metric":4242,"table":"254","flags":[]}
        ]"#,
        ),
    ] {
        crate::backend::inspect_routes(
            rows,
            &desired.context,
            default,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &mut backend.state,
        )
        .unwrap();
    }
    assert_eq!(
        backend.state.connected_prefixes,
        ["10.0.0.0/24".parse().unwrap(), "fd00::/64".parse().unwrap()].into()
    );
    assert_eq!(backend.state.routes.len(), 2);
    reconcile(&mut backend, &desired).unwrap();
    assert!(!backend.operations.iter().any(|op| op.starts_with("route")));
}

#[test]
fn route_inspection_preserves_terminal_defaults_and_foreign_route_attributes() {
    let desired = config(vec![peer("remote", KEY_A, &["10.0.0.2/32"])]);
    for row in [
        r#"{"dst":"default","type":"blackhole"}"#,
        r#"{"dst":"default","type":"8"}"#, // prohibit
        r#"{"dst":"10.0.0.0/24","dev":"vnet42","protocol":"242","scope":"link"}"#,
        r#"{"dst":"10.0.0.0/24","dev":"vnet42","protocol":"242","scope":"link","metric":17}"#,
        r#"{"dst":"10.0.0.0/24","dev":"vnet42","protocol":"242","scope":"host","metric":4242}"#,
        r#"{"dst":"10.0.0.0/24","dev":"vnet42","protocol":"242","scope":"link","metric":4242,"gateway":"192.0.2.1"}"#,
        r#"{"dst":"10.0.0.0/24","dev":"vnet42","protocol":"kernel","scope":"link","prefsrc":"10.0.0.1","gateway":"192.0.2.1"}"#,
        r#"{"dst":"10.0.0.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"10.0.0.1"}"#,
    ] {
        let mut row: serde_json::Value = serde_json::from_str(row).unwrap();
        row["table"] = 42.into();
        let mut backend = MockBackend::default();
        backend
            .state
            .local_addresses
            .insert("10.0.0.1/24".parse().unwrap());
        crate::backend::inspect_routes(
            &format!("[{row}]"),
            &desired.context,
            "0.0.0.0/0",
            &BTreeSet::new(),
            &BTreeSet::new(),
            &mut backend.state,
        )
        .unwrap();
        assert!(
            matches!(
                reconcile(&mut backend, &desired),
                Err(ReconcileError::RouteConflict(_))
            ),
            "{row}"
        );
        assert!(backend.operations.is_empty());
    }
}

#[test]
fn ambiguous_deletion_selectors_stop_the_entire_batch() {
    let desired = config(vec![]);
    let rows = r#"[
        {"dst":"fd42:1::/64","dev":"vnet42","table":42,"protocol":242,"metric":4242},
        {"dst":"fd42:2::/64","dev":"vnet42","table":42,"protocol":242,"metric":4242},
        {"dst":"fd42:2::/64","dev":"vnet42","table":42,"protocol":242,"metric":4242,"gateway":"fd42::1"}
    ]"#;
    let mut backend = MockBackend::default();
    crate::backend::inspect_routes(
        rows,
        &desired.context,
        "::/0",
        &BTreeSet::new(),
        &BTreeSet::new(),
        &mut backend.state,
    )
    .unwrap();
    assert_eq!(backend.state.routes.len(), 2);
    let initial = backend.state.clone();
    let result = reconcile(&mut backend, &desired);
    assert!(result.is_err(), "ambiguous route deletion was accepted");
    assert!(backend.operations.is_empty());
    assert_eq!(backend.state, initial);
}

#[test]
fn deletion_selectors_include_expanded_ipv6_nexthop_objects() {
    let desired = config(vec![]);
    let rows = r#"[
        {"dst":"fd42:1::/64","dev":"vnet42","table":42,"protocol":242,"metric":4242},
        {"dst":"fd42:2::/64","dev":"vnet42","table":42,"protocol":242,"metric":4242},
        {"dst":"fd42:2::/64","dev":"other","nhid":7,"table":42,"protocol":242,"metric":4242}
    ]"#;
    let mut backend = MockBackend::default();
    crate::backend::inspect_routes(
        rows,
        &desired.context,
        "::/0",
        &BTreeSet::new(),
        &BTreeSet::new(),
        &mut backend.state,
    )
    .unwrap();
    assert!(matches!(
        reconcile(&mut backend, &desired),
        Err(ReconcileError::AmbiguousRoute(_))
    ));
    assert!(backend.operations.is_empty());
}

#[test]
fn deletion_selectors_distinguish_ipv4_scope_and_type() {
    let desired = config(vec![]);
    let rows = r#"[
        {"dst":"10.2.0.0/16","dev":"vnet42","scope":"link","table":42,"protocol":242,"metric":4242},
        {"dst":"10.2.0.0/16","dev":"vnet42","scope":0,"gateway":"10.3.0.1","table":42,"protocol":242,"metric":4242},
        {"dst":"10.2.0.0/16","dev":"vnet42","scope":"253","type":"local","table":42,"protocol":242,"metric":4242}
    ]"#;
    let mut backend = MockBackend::default();
    crate::backend::inspect_routes(
        rows,
        &desired.context,
        "0.0.0.0/0",
        &BTreeSet::new(),
        &BTreeSet::new(),
        &mut backend.state,
    )
    .unwrap();
    reconcile(&mut backend, &desired).unwrap();
    assert!(backend.operations.contains(&"route-10.2.0.0/16".into()));
    assert!(
        backend
            .state
            .reserved_prefixes
            .contains(&"10.2.0.0/16".parse().unwrap())
    );
}

#[test]
fn legacy_ipv4_wildcard_metric_keeps_the_broader_ambiguity_check() {
    let desired = config(vec![]);
    let rows = r#"[
        {"dst":"10.2.0.0/16","dev":"vnet42","scope":"link","table":42,"protocol":"boot"},
        {"dst":"10.2.0.0/16","dev":"vnet42","scope":"global","table":42,"protocol":"boot","metric":17}
    ]"#;
    let mut backend = MockBackend::default();
    crate::backend::inspect_routes(
        rows,
        &desired.context,
        "0.0.0.0/0",
        &["10.2.0.0/16".parse().unwrap()].into(),
        &BTreeSet::new(),
        &mut backend.state,
    )
    .unwrap();
    assert!(matches!(
        reconcile(&mut backend, &desired),
        Err(ReconcileError::AmbiguousRoute(_))
    ));
    assert!(backend.operations.is_empty());
}

#[test]
fn legacy_ipv4_wildcard_metric_counts_tos_and_nexthop_competitors() {
    let desired = config(vec![]);
    let prefix = "10.2.0.0/16".parse().unwrap();
    let legacy = serde_json::json!({
        "dst": "10.2.0.0/16", "dev": "vnet42", "scope": "link", "table": 42,
        "protocol": "boot", "metric": 0
    });
    for competitor in [
        serde_json::json!({"dev": "vnet42", "tos": "0x10"}),
        serde_json::json!({"dev": "vnet42", "nhid": 7}),
        serde_json::json!({"nexthops": [{"dev": "vnet42"}], "dscp": 4}),
    ] {
        let mut row = legacy.clone();
        row["metric"] = 17.into();
        row.as_object_mut().unwrap().remove("dev");
        row.as_object_mut()
            .unwrap()
            .extend(competitor.as_object().unwrap().clone());
        let mut backend = MockBackend::default();
        crate::backend::inspect_routes(
            &serde_json::json!([legacy, row]).to_string(),
            &desired.context,
            "0.0.0.0/0",
            &[prefix].into(),
            &BTreeSet::new(),
            &mut backend.state,
        )
        .unwrap();
        assert_eq!(backend.state.routes.len(), 1);
        assert_eq!(
            backend.state.ambiguous_routes, backend.state.routes,
            "missed competitor {competitor}"
        );
        assert!(matches!(
            reconcile(&mut backend, &desired),
            Err(ReconcileError::AmbiguousRoute(found)) if found == prefix
        ));
        assert!(backend.operations.is_empty());
    }
}

#[test]
fn reconcile_is_idempotent_after_restart_inspection() {
    let desired = config(vec![peer("node", KEY_A, &["10.1.0.0/24"])]);
    let mut first = MockBackend::default();
    reconcile(&mut first, &desired).unwrap();
    let mut restarted = MockBackend {
        state: first.state,
        operations: Vec::new(),
        ..Default::default()
    };
    reconcile(&mut restarted, &desired).unwrap();
    assert!(restarted.operations.is_empty());
}

#[test]
fn reconcile_replaces_local_addresses_and_clears_a_stale_port() {
    let desired = OverlayConfig::new(
        OverlayContext::new(InterfaceName::new("vnet42").unwrap(), None, 42),
        PrivateKey::parse(KEY_A).unwrap(),
        None,
        vec![],
    )
    .unwrap()
    .with_local_addresses(["10.9.0.1/24".parse().unwrap()].into())
    .unwrap();
    let mut backend = MockBackend {
        state: BackendState {
            interface_configured: true,
            local_public_key: Some(PrivateKey::parse(KEY_A).unwrap().public_key()),
            listen_port: Some(51820),
            local_addresses: ["10.8.0.1/24".parse().unwrap()].into(),
            peers: BTreeSet::new(),
            routes: BTreeSet::new(),
            ..Default::default()
        },
        operations: Vec::new(),
        ..Default::default()
    };
    reconcile(&mut backend, &desired).unwrap();
    assert_eq!(backend.state.listen_port, None);
    assert_eq!(
        backend.state.local_addresses,
        desired.local_addresses().clone()
    );
    assert!(backend.operations.iter().any(|op| op == "interface"));
    assert!(
        backend
            .operations
            .iter()
            .any(|op| op.starts_with("address-"))
    );
    assert!(
        backend
            .operations
            .iter()
            .any(|op| op.starts_with("address+"))
    );
}

#[test]
fn namespace_names_reject_command_argument_metacharacters() {
    assert!(NamespaceName::new("tenant-a").is_ok());
    assert!(NamespaceName::new("../tenant").is_err());
    assert!(NamespaceName::new("tenant;id").is_err());
}

#[test]
fn reconcile_rotates_the_local_key_even_when_the_port_is_unchanged() {
    let desired = OverlayConfig::new(
        OverlayContext::new(InterfaceName::new("vnet42").unwrap(), None, 42),
        PrivateKey::parse(KEY_B).unwrap(),
        Some(51820),
        vec![],
    )
    .unwrap();
    let mut backend = MockBackend {
        state: BackendState {
            interface_configured: true,
            local_public_key: Some(PrivateKey::parse(KEY_A).unwrap().public_key()),
            listen_port: Some(51820),
            ..BackendState::default()
        },
        operations: Vec::new(),
        ..Default::default()
    };
    reconcile(&mut backend, &desired).unwrap();
    assert_eq!(backend.operations, vec!["interface"]);
    assert_eq!(
        backend.state.local_public_key,
        Some(PrivateKey::parse(KEY_B).unwrap().public_key())
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root, iproute2, wireguard-tools, and kernel WireGuard support"]
fn linux_backend_establishes_encrypted_connectivity_between_namespaces() {
    use std::net::IpAddr;
    use std::process::Command;

    fn run(args: &[&str]) {
        let output = Command::new("ip").args(args).output().unwrap();
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn key() -> PrivateKey {
        let output = Command::new("wg").arg("genkey").output().unwrap();
        assert!(output.status.success());
        PrivateKey::parse(String::from_utf8(output.stdout).unwrap().trim()).unwrap()
    }
    struct Cleanup(Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for namespace in &self.0 {
                let _ = Command::new("ip")
                    .args(["netns", "del", namespace])
                    .status();
            }
        }
    }

    let suffix = std::process::id();
    let left_ns = format!("vwg-l-{suffix}");
    let right_ns = format!("vwg-r-{suffix}");
    let cleanup = Cleanup(vec![left_ns.clone(), right_ns.clone()]);
    let left_if = format!("vwl{suffix}");
    let right_if = format!("vwr{suffix}");
    run(&["netns", "add", &left_ns]);
    run(&["netns", "add", &right_ns]);
    run(&[
        "link", "add", &left_if, "type", "veth", "peer", "name", &right_if,
    ]);
    run(&["link", "set", &left_if, "netns", &left_ns]);
    run(&["link", "set", &right_if, "netns", &right_ns]);
    run(&[
        "-n",
        &left_ns,
        "addr",
        "add",
        "192.0.2.1/24",
        "dev",
        &left_if,
    ]);
    run(&[
        "-n",
        &right_ns,
        "addr",
        "add",
        "192.0.2.2/24",
        "dev",
        &right_if,
    ]);
    run(&["-n", &left_ns, "link", "set", "lo", "up"]);
    run(&["-n", &right_ns, "link", "set", "lo", "up"]);
    run(&["-n", &left_ns, "link", "set", &left_if, "up"]);
    run(&["-n", &right_ns, "link", "set", &right_if, "up"]);

    let left_key = key();
    let right_key = key();
    let left_public_key = left_key.public_key();
    let right_public_key = right_key.public_key();
    let family = std::env::var("VNET_TEST_WG_FAMILY").unwrap_or_else(|_| "4".into());
    let (left_address, right_address, prefix, ping_family, ping_payload) = match family.as_str() {
        "4" => ("10.254.0.1", "10.254.0.2", "/32", "-4", "1352"),
        "6" => ("fd42:254::1", "fd42:254::2", "/128", "-6", "1312"),
        other => panic!("VNET_TEST_WG_FAMILY must be 4 or 6, got {other:?}"),
    };
    let left_ip: IpAddr = left_address.parse().unwrap();
    let right_ip: IpAddr = right_address.parse().unwrap();
    let left_prefix = format!("{left_address}{prefix}");
    let right_prefix = format!("{right_address}{prefix}");
    let left = OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("wg-left").unwrap(),
            Some(NamespaceName::new(&left_ns).unwrap()),
            254,
        )
        .with_socket_namespace(SocketNamespace::Root),
        left_key,
        Some(51821),
        vec![
            PeerConfig::new(
                NodeIdentity::new("right").unwrap(),
                right_public_key,
                Some("127.0.0.1:51822".parse().unwrap()),
                [right_prefix.parse().unwrap()].into(),
                Some(1),
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_local_addresses([left_prefix.parse().unwrap()].into())
    .unwrap()
    .with_mtu(1380)
    .unwrap();
    let right = OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("wg-right").unwrap(),
            Some(NamespaceName::new(&right_ns).unwrap()),
            254,
        )
        .with_socket_namespace(SocketNamespace::Root),
        right_key,
        Some(51822),
        vec![
            PeerConfig::new(
                NodeIdentity::new("left").unwrap(),
                left_public_key,
                Some("127.0.0.1:51821".parse().unwrap()),
                [left_prefix.parse().unwrap()].into(),
                Some(1),
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_local_addresses([right_prefix.parse().unwrap()].into())
    .unwrap()
    .with_mtu(1380)
    .unwrap();

    let mut backend = LinuxBackend::new();
    reconcile(&mut backend, &left).unwrap();
    reconcile(&mut backend, &right).unwrap();
    for (namespace, interface) in [(&left_ns, "wg-left"), (&right_ns, "wg-right")] {
        let output = Command::new("ip")
            .args(["-n", namespace, "-o", "link", "show", "dev", interface])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("mtu 1380"),
            "configured WireGuard MTU was not applied: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    // Re-reading kernel state must leave both configs unchanged.
    reconcile(&mut backend, &left).unwrap();
    reconcile(&mut backend, &right).unwrap();
    let assert_traffic = || {
        let output = Command::new("ip")
            .args([
                "netns",
                "exec",
                &left_ns,
                "ping",
                ping_family,
                "-c",
                "1",
                "-W",
                "3",
                "-M",
                "do",
                "-s",
                ping_payload,
                "-I",
                &left_ip.to_string(),
                &right_ip.to_string(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "encrypted overlay ping failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    assert_traffic();
    crash_recovery::exercise(&left, &right_ns, assert_traffic);
    drop(cleanup);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root, iproute2, ping, wireguard-tools, and kernel WireGuard support"]
fn linux_backend_propagates_ipv6_packet_too_big_from_routed_underlay() {
    use std::process::Command;

    fn checked(program: &str, args: &[&str]) -> String {
        let output = Command::new(program).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
    fn ip(args: &[&str]) -> String {
        checked("ip", args)
    }
    struct Cleanup(Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for namespace in &self.0 {
                let _ = Command::new("ip")
                    .args(["netns", "del", namespace])
                    .status();
            }
        }
    }

    assert_eq!(checked("id", &["-u"]).trim(), "0", "requires root");
    let suffix = std::process::id() % 10_000;
    let left_router = format!("pm-lr-{suffix}");
    let right_router = format!("pm-rr-{suffix}");
    let left_underlay = format!("pm-lu-{suffix}");
    let right_underlay = format!("pm-ru-{suffix}");
    let middle = format!("pm-mid-{suffix}");
    let cleanup = Cleanup(vec![
        left_router.clone(),
        right_router.clone(),
        left_underlay.clone(),
        right_underlay.clone(),
        middle.clone(),
    ]);
    for namespace in &cleanup.0 {
        ip(&["netns", "add", namespace]);
    }

    ip(&["link", "add", "pl0", "type", "veth", "peer", "name", "pm0"]);
    ip(&["link", "set", "pl0", "netns", &left_underlay]);
    ip(&["link", "set", "pm0", "netns", &middle]);
    ip(&["link", "add", "pm1", "type", "veth", "peer", "name", "pr0"]);
    ip(&["link", "set", "pm1", "netns", &middle]);
    ip(&["link", "set", "pr0", "netns", &right_underlay]);
    for namespace in &cleanup.0 {
        ip(&["-n", namespace, "link", "set", "lo", "up"]);
    }
    for (namespace, device, mtu) in [
        (&left_underlay, "pl0", "1500"),
        (&middle, "pm0", "1500"),
        (&middle, "pm1", "1380"),
        (&right_underlay, "pr0", "1500"),
    ] {
        ip(&[
            "-n", namespace, "link", "set", "dev", device, "mtu", mtu, "up",
        ]);
    }
    for (namespace, address, device) in [
        (&left_underlay, "2001:db8:1::1/64", "pl0"),
        (&middle, "2001:db8:1::2/64", "pm0"),
        (&middle, "2001:db8:2::1/64", "pm1"),
        (&right_underlay, "2001:db8:2::2/64", "pr0"),
    ] {
        ip(&[
            "-n", namespace, "-6", "address", "add", address, "dev", device, "nodad",
        ]);
    }
    for (namespace, device, address) in [
        (&left_underlay, "pl0", "02:00:00:00:01:01"),
        (&middle, "pm0", "02:00:00:00:01:02"),
        (&middle, "pm1", "02:00:00:00:02:01"),
        (&right_underlay, "pr0", "02:00:00:00:02:02"),
    ] {
        ip(&[
            "-n", namespace, "link", "set", "dev", device, "address", address,
        ]);
    }
    for (namespace, address, mac, device) in [
        (&left_underlay, "2001:db8:1::2", "02:00:00:00:01:02", "pl0"),
        (&middle, "2001:db8:1::1", "02:00:00:00:01:01", "pm0"),
        (&middle, "2001:db8:2::2", "02:00:00:00:02:02", "pm1"),
        (&right_underlay, "2001:db8:2::1", "02:00:00:00:02:01", "pr0"),
    ] {
        ip(&[
            "-n",
            namespace,
            "-6",
            "neigh",
            "add",
            address,
            "lladdr",
            mac,
            "dev",
            device,
            "nud",
            "permanent",
        ]);
    }
    ip(&[
        "-n",
        &left_underlay,
        "-6",
        "route",
        "add",
        "2001:db8:2::2/128",
        "via",
        "2001:db8:1::2",
    ]);
    ip(&[
        "-n",
        &right_underlay,
        "-6",
        "route",
        "add",
        "2001:db8:1::1/128",
        "via",
        "2001:db8:2::1",
    ]);
    checked(
        "ip",
        &[
            "netns",
            "exec",
            &middle,
            "sysctl",
            "-qw",
            "net.ipv6.conf.all.forwarding=1",
        ],
    );

    let underlay_ping = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_underlay,
            "ping",
            "-6",
            "-I",
            "pl0",
            "-c",
            "1",
            "-W",
            "2",
            "2001:db8:2::2",
        ])
        .output()
        .unwrap();
    assert!(
        underlay_ping.status.success(),
        "underlay IPv6 path must be reachable before WireGuard:\n{}\n{}\nLEFT ADDRESSES:\n{}\nLEFT ROUTES:\n{}\nMIDDLE ADDRESSES:\n{}\nMIDDLE ROUTES:\n{}\nFORWARDING:\n{}",
        String::from_utf8_lossy(&underlay_ping.stdout),
        String::from_utf8_lossy(&underlay_ping.stderr),
        ip(&["-n", &left_underlay, "-6", "address", "show"]),
        ip(&["-n", &left_underlay, "-6", "route", "show", "table", "all"]),
        ip(&["-n", &middle, "-6", "address", "show"]),
        ip(&["-n", &middle, "-6", "route", "show", "table", "all"]),
        checked(
            "ip",
            &[
                "netns",
                "exec",
                &middle,
                "sysctl",
                "-n",
                "net.ipv6.conf.all.forwarding",
            ],
        ),
    );

    let pmtu_probe = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_underlay,
            "ping",
            "-6",
            "-I",
            "pl0",
            "-M",
            "do",
            "-c",
            "1",
            "-W",
            "2",
            "-s",
            "1341",
            "2001:db8:2::2",
        ])
        .output()
        .unwrap();
    let pmtu_output = format!(
        "{}{}",
        String::from_utf8_lossy(&pmtu_probe.stdout),
        String::from_utf8_lossy(&pmtu_probe.stderr)
    )
    .to_lowercase();
    assert!(
        pmtu_output.contains("packet too big"),
        "oversized underlay probe must discover IPv6 path MTU before overlay setup:\n{pmtu_output}"
    );

    let left_key = PrivateKey::parse(checked("wg", &["genkey"]).trim().to_owned()).unwrap();
    let right_key = PrivateKey::parse(checked("wg", &["genkey"]).trim().to_owned()).unwrap();
    let left = OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("wg-pmtu-l").unwrap(),
            Some(NamespaceName::new(&left_router).unwrap()),
            254,
        )
        .with_socket_namespace(SocketNamespace::Named(
            NamespaceName::new(&left_underlay).unwrap(),
        )),
        left_key.clone(),
        Some(51831),
        vec![
            PeerConfig::new(
                NodeIdentity::new("pmtu-right").unwrap(),
                right_key.public_key(),
                Some("[2001:db8:2::2]:51832".parse().unwrap()),
                ["fd42:1::2/128".parse().unwrap()].into(),
                Some(1),
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_local_addresses(["fd42:1::1/128".parse().unwrap()].into())
    .unwrap()
    .with_mtu(1500)
    .unwrap();
    let right = OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("wg-pmtu-r").unwrap(),
            Some(NamespaceName::new(&right_router).unwrap()),
            254,
        )
        .with_socket_namespace(SocketNamespace::Named(
            NamespaceName::new(&right_underlay).unwrap(),
        )),
        right_key.clone(),
        Some(51832),
        vec![
            PeerConfig::new(
                NodeIdentity::new("pmtu-left").unwrap(),
                left_key.public_key(),
                Some("[2001:db8:1::1]:51831".parse().unwrap()),
                ["fd42:1::1/128".parse().unwrap()].into(),
                Some(1),
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_local_addresses(["fd42:1::2/128".parse().unwrap()].into())
    .unwrap()
    .with_mtu(1500)
    .unwrap();

    let mut backend = LinuxBackend::new();
    reconcile(&mut backend, &left).unwrap();
    let left_mtu = backend.inspect(&left.context).unwrap().mtu;
    assert_eq!(
        left_mtu,
        Some(1296),
        "reconcile should apply the discovered path MTU; underlay route: {}; JSON: {}",
        ip(&["-n", &left_underlay, "-6", "route", "get", "2001:db8:2::2"]),
        ip(&[
            "-n",
            &left_underlay,
            "-6",
            "-j",
            "route",
            "get",
            "2001:db8:2::2"
        ])
    );
    reconcile(&mut backend, &right).unwrap();
    let fits = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_router,
            "ping",
            "-6",
            "-I",
            "fd42:1::1",
            "-M",
            "do",
            "-c",
            "1",
            "-W",
            "3",
            "-s",
            "1232",
            "fd42:1::2",
        ])
        .output()
        .unwrap();
    assert!(
        fits.status.success(),
        "1280-byte inner IPv6 packet should fit the 1380-byte underlay:\n{}\n{}\nLEFT ROUTES:\n{}\nRIGHT ROUTES:\n{}\nLEFT WG:\n{}\nRIGHT WG:\n{}\nUNDERLAY ROUTE:\n{}",
        String::from_utf8_lossy(&fits.stdout),
        String::from_utf8_lossy(&fits.stderr),
        ip(&["-n", &left_router, "-6", "route", "show", "table", "all"]),
        ip(&["-n", &right_router, "-6", "route", "show", "table", "all"]),
        ip(&["netns", "exec", &left_router, "wg", "show"]),
        ip(&["netns", "exec", &right_router, "wg", "show"]),
        ip(&["-n", &left_underlay, "-6", "route", "get", "2001:db8:2::2"]),
    );

    let too_large = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_router,
            "ping",
            "-6",
            "-I",
            "fd42:1::1",
            "-M",
            "do",
            "-c",
            "1",
            "-W",
            "3",
            "-s",
            "1249",
            "fd42:1::2",
        ])
        .output()
        .unwrap();
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&too_large.stdout),
        String::from_utf8_lossy(&too_large.stderr)
    )
    .to_lowercase();
    assert!(
        output.contains("packet too big") || output.contains("message too long"),
        "oversized IPv6 packet must receive ICMPv6 Packet Too Big or a local MTU error instead of being silently dropped:\n{output}"
    );
    drop(cleanup);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root, iproute2, ping, wireguard-tools, and kernel WireGuard support"]
fn linux_backend_propagates_ipv4_packet_too_big_from_routed_underlay() {
    use std::process::Command;

    fn checked(program: &str, args: &[&str]) -> String {
        let output = Command::new(program).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
    fn ip(args: &[&str]) -> String {
        checked("ip", args)
    }
    struct Cleanup(Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for namespace in &self.0 {
                let _ = Command::new("ip")
                    .args(["netns", "del", namespace])
                    .status();
            }
        }
    }

    assert_eq!(checked("id", &["-u"]).trim(), "0", "requires root");
    let suffix = std::process::id() % 10_000;
    let left_router = format!("pm-lr-{suffix}");
    let right_router = format!("pm-rr-{suffix}");
    let left_underlay = format!("pm-lu-{suffix}");
    let right_underlay = format!("pm-ru-{suffix}");
    let middle = format!("pm-mid-{suffix}");
    let cleanup = Cleanup(vec![
        left_router.clone(),
        right_router.clone(),
        left_underlay.clone(),
        right_underlay.clone(),
        middle.clone(),
    ]);
    for namespace in &cleanup.0 {
        ip(&["netns", "add", namespace]);
    }

    ip(&["link", "add", "pl0", "type", "veth", "peer", "name", "pm0"]);
    ip(&["link", "set", "pl0", "netns", &left_underlay]);
    ip(&["link", "set", "pm0", "netns", &middle]);
    ip(&["link", "add", "pm1", "type", "veth", "peer", "name", "pr0"]);
    ip(&["link", "set", "pm1", "netns", &middle]);
    ip(&["link", "set", "pr0", "netns", &right_underlay]);
    for namespace in &cleanup.0 {
        ip(&["-n", namespace, "link", "set", "lo", "up"]);
    }
    for (namespace, device, mtu) in [
        (&left_underlay, "pl0", "1500"),
        (&middle, "pm0", "1500"),
        (&middle, "pm1", "1380"),
        (&right_underlay, "pr0", "1500"),
    ] {
        ip(&[
            "-n", namespace, "link", "set", "dev", device, "mtu", mtu, "up",
        ]);
    }
    for (namespace, address, device) in [
        (&left_underlay, "192.0.2.1/24", "pl0"),
        (&middle, "192.0.2.2/24", "pm0"),
        (&middle, "198.51.100.1/24", "pm1"),
        (&right_underlay, "198.51.100.2/24", "pr0"),
    ] {
        ip(&[
            "-n", namespace, "-4", "address", "add", address, "dev", device,
        ]);
    }
    for (namespace, device, address) in [
        (&left_underlay, "pl0", "02:00:00:00:01:01"),
        (&middle, "pm0", "02:00:00:00:01:02"),
        (&middle, "pm1", "02:00:00:00:02:01"),
        (&right_underlay, "pr0", "02:00:00:00:02:02"),
    ] {
        ip(&[
            "-n", namespace, "link", "set", "dev", device, "address", address,
        ]);
    }
    for (namespace, address, mac, device) in [
        (&left_underlay, "192.0.2.2", "02:00:00:00:01:02", "pl0"),
        (&middle, "192.0.2.1", "02:00:00:00:01:01", "pm0"),
        (&middle, "198.51.100.2", "02:00:00:00:02:02", "pm1"),
        (&right_underlay, "198.51.100.1", "02:00:00:00:02:01", "pr0"),
    ] {
        ip(&[
            "-n",
            namespace,
            "-4",
            "neigh",
            "add",
            address,
            "lladdr",
            mac,
            "dev",
            device,
            "nud",
            "permanent",
        ]);
    }
    ip(&[
        "-n",
        &left_underlay,
        "-4",
        "route",
        "add",
        "198.51.100.2/32",
        "via",
        "192.0.2.2",
    ]);
    ip(&[
        "-n",
        &right_underlay,
        "-4",
        "route",
        "add",
        "192.0.2.1/32",
        "via",
        "198.51.100.1",
    ]);
    checked(
        "ip",
        &[
            "netns",
            "exec",
            &middle,
            "sysctl",
            "-qw",
            "net.ipv4.ip_forward=1",
        ],
    );

    let underlay_ping = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_underlay,
            "ping",
            "-I",
            "pl0",
            "-c",
            "1",
            "-W",
            "2",
            "198.51.100.2",
        ])
        .output()
        .unwrap();
    assert!(
        underlay_ping.status.success(),
        "underlay IPv4 path must be reachable before WireGuard:\n{}\n{}\nLEFT ADDRESSES:\n{}\nLEFT ROUTES:\n{}\nMIDDLE ADDRESSES:\n{}\nMIDDLE ROUTES:\n{}\nFORWARDING:\n{}",
        String::from_utf8_lossy(&underlay_ping.stdout),
        String::from_utf8_lossy(&underlay_ping.stderr),
        ip(&["-n", &left_underlay, "-4", "address", "show"]),
        ip(&["-n", &left_underlay, "-4", "route", "show", "table", "all"]),
        ip(&["-n", &middle, "-4", "address", "show"]),
        ip(&["-n", &middle, "-4", "route", "show", "table", "all"]),
        checked(
            "ip",
            &[
                "netns",
                "exec",
                &middle,
                "sysctl",
                "-n",
                "net.ipv4.ip_forward",
            ],
        ),
    );

    let pmtu_probe = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_underlay,
            "ping",
            "-I",
            "pl0",
            "-M",
            "do",
            "-c",
            "1",
            "-W",
            "2",
            "-s",
            "1353",
            "198.51.100.2",
        ])
        .output()
        .unwrap();
    let pmtu_output = format!(
        "{}{}",
        String::from_utf8_lossy(&pmtu_probe.stdout),
        String::from_utf8_lossy(&pmtu_probe.stderr)
    )
    .to_lowercase();
    assert!(
        pmtu_output.contains("frag needed") || pmtu_output.contains("message too long"),
        "oversized underlay probe must discover IPv4 path MTU before overlay setup:\n{pmtu_output}"
    );

    let left_key = PrivateKey::parse(checked("wg", &["genkey"]).trim().to_owned()).unwrap();
    let right_key = PrivateKey::parse(checked("wg", &["genkey"]).trim().to_owned()).unwrap();
    let left = OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("wg-pmtu-l").unwrap(),
            Some(NamespaceName::new(&left_router).unwrap()),
            254,
        )
        .with_socket_namespace(SocketNamespace::Named(
            NamespaceName::new(&left_underlay).unwrap(),
        )),
        left_key.clone(),
        Some(51831),
        vec![
            PeerConfig::new(
                NodeIdentity::new("pmtu-right").unwrap(),
                right_key.public_key(),
                Some("198.51.100.2:51832".parse().unwrap()),
                ["10.42.0.2/32".parse().unwrap()].into(),
                Some(1),
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_local_addresses(["10.42.0.1/32".parse().unwrap()].into())
    .unwrap()
    .with_mtu(1500)
    .unwrap();
    let right = OverlayConfig::new(
        OverlayContext::new(
            InterfaceName::new("wg-pmtu-r").unwrap(),
            Some(NamespaceName::new(&right_router).unwrap()),
            254,
        )
        .with_socket_namespace(SocketNamespace::Named(
            NamespaceName::new(&right_underlay).unwrap(),
        )),
        right_key.clone(),
        Some(51832),
        vec![
            PeerConfig::new(
                NodeIdentity::new("pmtu-left").unwrap(),
                left_key.public_key(),
                Some("192.0.2.1:51831".parse().unwrap()),
                ["10.42.0.1/32".parse().unwrap()].into(),
                Some(1),
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_local_addresses(["10.42.0.2/32".parse().unwrap()].into())
    .unwrap()
    .with_mtu(1500)
    .unwrap();

    let mut backend = LinuxBackend::new();
    reconcile(&mut backend, &left).unwrap();
    let left_mtu = backend.inspect(&left.context).unwrap().mtu;
    assert_eq!(
        left_mtu,
        Some(1312),
        "reconcile should apply the discovered path MTU; underlay route: {}; JSON: {}",
        ip(&["-n", &left_underlay, "-4", "route", "get", "198.51.100.2"]),
        ip(&[
            "-n",
            &left_underlay,
            "-4",
            "-j",
            "route",
            "get",
            "198.51.100.2"
        ])
    );
    reconcile(&mut backend, &right).unwrap();
    let fits = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_router,
            "ping",
            "-I",
            "10.42.0.1",
            "-M",
            "do",
            "-c",
            "1",
            "-W",
            "3",
            "-s",
            "1284",
            "10.42.0.2",
        ])
        .output()
        .unwrap();
    assert!(
        fits.status.success(),
        "1312-byte inner IPv4 packet should fit the 1380-byte underlay:\n{}\n{}\nLEFT ROUTES:\n{}\nRIGHT ROUTES:\n{}\nLEFT WG:\n{}\nRIGHT WG:\n{}\nUNDERLAY ROUTE:\n{}",
        String::from_utf8_lossy(&fits.stdout),
        String::from_utf8_lossy(&fits.stderr),
        ip(&["-n", &left_router, "-4", "route", "show", "table", "all"]),
        ip(&["-n", &right_router, "-4", "route", "show", "table", "all"]),
        ip(&["netns", "exec", &left_router, "wg", "show"]),
        ip(&["netns", "exec", &right_router, "wg", "show"]),
        ip(&["-n", &left_underlay, "-4", "route", "get", "198.51.100.2"]),
    );

    let too_large = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_router,
            "ping",
            "-I",
            "10.42.0.1",
            "-M",
            "do",
            "-c",
            "1",
            "-W",
            "3",
            "-s",
            "1313",
            "10.42.0.2",
        ])
        .output()
        .unwrap();
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&too_large.stdout),
        String::from_utf8_lossy(&too_large.stderr)
    )
    .to_lowercase();
    assert!(
        output.contains("frag needed") || output.contains("message too long"),
        "oversized IPv4 packet must receive ICMPv4 Fragmentation Needed or a local MTU error instead of being silently dropped:\n{output}"
    );
    drop(cleanup);
}

#[test]
fn renewal_checks_exact_interface_peers_routes_and_conflicts_without_reapplying() {
    let desired = config(vec![peer("remote", KEY_B, &["10.0.2.0/24"])]);
    let mut backend = MockBackend::default();
    assert!(!is_applied(&mut backend, &desired).unwrap());
    reconcile(&mut backend, &desired).unwrap();
    backend.operations.clear();
    assert!(is_applied(&mut backend, &desired).unwrap());
    let healthy = backend.state.clone();
    for change in ["peer", "key", "port", "mtu", "address", "route", "conflict"] {
        backend.state = healthy.clone();
        match change {
            "peer" => backend.state.peers.clear(),
            "key" => backend.state.local_public_key = None,
            "port" => backend.state.listen_port = Some(1),
            "mtu" => backend.state.mtu = Some(1200),
            "address" => {
                backend
                    .state
                    .local_addresses
                    .insert("10.5.0.1/32".parse().unwrap());
            }
            "route" => backend.state.routes.clear(),
            _ => {
                backend
                    .state
                    .reserved_prefixes
                    .insert("10.0.2.1/32".parse().unwrap());
            }
        }
        assert!(!is_applied(&mut backend, &desired).unwrap(), "{change}");
    }
    assert!(backend.operations.is_empty());
}
