use crate::*;
use ipnet::IpNet;
use std::{collections::BTreeSet, net::SocketAddr};

const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const KEY_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

#[derive(Default)]
struct MockBackend {
    fail_peer_update: bool,
    state: BackendState,
    operations: Vec<String>,
}
impl Backend for MockBackend {
    type Error = std::io::Error;
    fn inspect(&mut self, _: &OverlayContext) -> Result<BackendState, Self::Error> {
        Ok(self.state.clone())
    }
    fn configure_interface(
        &mut self,
        _: &OverlayContext,
        key: &PrivateKey,
        port: Option<u16>,
    ) -> Result<(), Self::Error> {
        self.operations.push("interface".into());
        self.state.interface_configured = true;
        self.state.local_public_key = Some(key.public_key());
        self.state.listen_port = port;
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
    fn upsert_route(&mut self, _: &OverlayContext, route: &RouteState) -> Result<(), Self::Error> {
        self.operations.push(format!("route+{}", route.prefix));
        self.state.routes.replace(route.clone());
        Ok(())
    }
    fn remove_route(&mut self, _: &OverlayContext, prefix: IpNet) -> Result<(), Self::Error> {
        self.operations.push(format!("route-{prefix}"));
        self.state.routes.retain(|route| route.prefix != prefix);
        Ok(())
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
fn reconcile_removes_stale_state_before_installing_authorized_route() {
    let desired = config(vec![peer("new", KEY_A, &["10.1.0.0/24"])]);
    let stale_peer = PeerState {
        public_key: PublicKey::parse(KEY_B).unwrap(),
        endpoint: None,
        allowed_prefixes: ["10.2.0.0/24".parse().unwrap()].into(),
        persistent_keepalive: None,
    };
    let stale_route = RouteState {
        prefix: "10.2.0.0/24".parse().unwrap(),
        peer: stale_peer.public_key.clone(),
    };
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
    assert!(backend.operations[0].starts_with("route-"));
    assert!(backend.operations[1].starts_with("peer-"));
    assert_eq!(
        backend.state.routes.iter().next().unwrap().peer,
        PublicKey::parse(KEY_A).unwrap()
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
                ["10.254.0.2/32".parse().unwrap()].into(),
                Some(1),
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_local_addresses(["10.254.0.1/32".parse().unwrap()].into())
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
                ["10.254.0.1/32".parse().unwrap()].into(),
                Some(1),
            )
            .unwrap(),
        ],
    )
    .unwrap()
    .with_local_addresses(["10.254.0.2/32".parse().unwrap()].into())
    .unwrap();

    let mut backend = LinuxBackend::new();
    reconcile(&mut backend, &left).unwrap();
    reconcile(&mut backend, &right).unwrap();
    // Re-reading kernel state must leave both configs unchanged.
    reconcile(&mut backend, &left).unwrap();
    reconcile(&mut backend, &right).unwrap();
    let output = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_ns,
            "ping",
            "-c",
            "1",
            "-W",
            "3",
            "-I",
            "10.254.0.1",
            "10.254.0.2",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "encrypted overlay ping failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    drop(cleanup);
}
