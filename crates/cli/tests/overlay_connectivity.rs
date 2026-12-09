#![cfg(target_os = "linux")]

use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::Write,
    net::UdpSocket,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use vnet_controller::Store;
use vnet_core::{NetworkConfig, NetworkSpec};
use vnet_identity::IdentityStore;
use vnet_overlay::{
    Backend, InterfaceName, LinuxBackend, NamespaceName, OverlayContext, PrivateKey,
};

// Public test fixtures for the unprivileged key-loading tests.
const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const OTHER_KEY: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "vnet-overlay-test-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn apply_network(db: &Path, network: &str) {
    Store::open(db)
        .unwrap()
        .apply(&NetworkConfig {
            network: NetworkSpec {
                name: network.into(),
                cidr: "10.254.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        })
        .unwrap();
}

fn enroll(store: &IdentityStore, network: &str, identity: &str, key: &PrivateKey, prefix: &str) {
    enroll_prefixes(store, network, identity, key, &[prefix]);
}

fn enroll_prefixes(
    store: &IdentityStore,
    network: &str,
    identity: &str,
    key: &PrivateKey,
    prefixes: &[&str],
) {
    let prefixes: Vec<_> = prefixes.iter().map(|p| p.parse().unwrap()).collect();
    let token = store
        .issue_enrollment(network, identity, &prefixes, 200)
        .unwrap();
    store
        .enroll(&token.secret, key.public_key().as_str(), 100)
        .unwrap();
}

fn write_key_file(path: &Path, contents: &str, mode: u32) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file.set_permissions(Permissions::from_mode(mode)).unwrap();
}

fn overlay_command(
    db: &Path,
    network: &str,
    identity: &str,
    key: &Path,
    addresses: &[&str],
    port: u16,
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vnet"));
    command
        .arg("--db")
        .arg(db)
        .args([
            "overlay",
            "reconcile",
            "--network",
            network,
            "--identity",
            identity,
        ])
        .arg("--private-key-file")
        .arg(key)
        .arg("--address")
        .args(addresses)
        .arg("--listen-port")
        .arg(port.to_string());
    command
}

fn assert_overlay_error(output: Output, expected: &str) {
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains(expected),
        "expected {expected:?}, got {error}"
    );
    assert!(!error.contains(KEY), "the error disclosed the test key");
    assert!(
        !String::from_utf8(output.stdout).unwrap().contains(KEY),
        "stdout disclosed the test key"
    );
}

fn check_key_error(setup: impl FnOnce(&Path), expected: &str) {
    let dir = TestDirectory::new();
    let db = dir.0.join("vnet.db");
    apply_network(&db, "blue");
    let store = IdentityStore::open(db.with_extension("identity.db")).unwrap();
    enroll(
        &store,
        "blue",
        "node-a",
        &PrivateKey::parse(KEY).unwrap(),
        "10.254.0.0/24",
    );
    let key = dir.0.join("node-a.key");
    setup(&key);
    let output = overlay_command(&db, "blue", "node-a", &key, &["0.0.0.0/0"], 51820)
        .output()
        .unwrap();
    assert_overlay_error(output, expected);
}

#[test]
fn final_rejects_private_key_removal_sentinel() {
    check_key_error(
        |path| write_key_file(path, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 0o600),
        "all-zero",
    );
}

#[test]
fn rejects_invalid_private_key_contents() {
    check_key_error(
        |path| write_key_file(path, "not a WireGuard key", 0o600),
        "canonical base64",
    );
    check_key_error(
        |path| write_key_file(path, &"A".repeat(47), 0o600),
        "file size",
    );
    check_key_error(
        |path| write_key_file(path, &format!("{KEY} "), 0o600),
        "canonical base64",
    );
}

#[test]
fn rejects_missing_and_non_regular_private_key_files() {
    check_key_error(|_| {}, "open WireGuard private key file");
    check_key_error(|path| fs::create_dir(path).unwrap(), "regular file");
}

#[test]
fn rejects_symlink_to_protected_private_key() {
    check_key_error(
        |path| {
            let target = path.with_extension("target");
            write_key_file(&target, KEY, 0o600);
            symlink(target, path).unwrap();
        },
        "open WireGuard private key file",
    );
}

#[test]
fn rejects_private_key_files_with_permissions_outside_mode_0600() {
    for mode in [0o640, 0o604, 0o700] {
        check_key_error(
            |path| write_key_file(path, KEY, mode),
            "mode 0600 or stricter",
        );
    }
}

#[test]
fn accepts_owner_only_canonical_private_key() {
    for mode in [0o600, 0o400] {
        check_key_error(
            |path| write_key_file(path, &format!("{KEY}\n"), mode),
            "local overlay addresses",
        );
    }
}

#[test]
fn rejects_invalid_network_membership_key_port_and_addresses() {
    let dir = TestDirectory::new();
    let db = dir.0.join("vnet.db");
    let key_file = dir.0.join("node-a.key");
    apply_network(&db, "blue");
    apply_network(&db, "green");
    write_key_file(&key_file, KEY, 0o600);
    let store = IdentityStore::open(db.with_extension("identity.db")).unwrap();
    enroll(
        &store,
        "blue",
        "node-a",
        &PrivateKey::parse(KEY).unwrap(),
        "10.254.0.0/24",
    );
    enroll(
        &store,
        "blue",
        "node-b",
        &PrivateKey::parse(OTHER_KEY).unwrap(),
        "10.254.1.0/24",
    );
    let address = "10.254.0.1/32";

    for (network, identity, addresses, port, expected) in [
        (
            "missing",
            "node-a",
            &[address][..],
            51820,
            "network `missing` was not found",
        ),
        (
            "green",
            "node-a",
            &[address][..],
            51820,
            "not an active member",
        ),
        ("blue", "node-b", &[address][..], 51820, "does not match"),
        (
            "blue",
            "node-a",
            &[address][..],
            0,
            "listen port must be non-zero",
        ),
        (
            "blue",
            "node-a",
            &[address, "ff02::1/128"][..],
            51820,
            "local overlay addresses",
        ),
    ] {
        assert_overlay_error(
            overlay_command(&db, network, identity, &key_file, addresses, port)
                .output()
                .unwrap(),
            expected,
        );
    }
    store.revoke("node-a").unwrap();
    assert_overlay_error(
        overlay_command(&db, "blue", "node-a", &key_file, &[address], 51820)
            .output()
            .unwrap(),
        "not an active member",
    );
}

#[track_caller]
fn run(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?} failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

struct RouterNamespace(String);

impl RouterNamespace {
    fn new(network: &str) -> Self {
        let name = vnet_dataplane::router_namespace_name(network);
        run(Command::new("ip").args(["netns", "add", &name]));
        let router = Self(name);
        run(Command::new("ip").args(["-n", &router.0, "link", "set", "lo", "up"]));
        router
    }

    fn exec(&self, program: &str, args: &[&str]) -> String {
        namespace_exec(&self.0, program, args)
    }
}

impl Drop for RouterNamespace {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", &self.0]).status();
    }
}

fn namespace_exec(namespace: &str, program: &str, args: &[&str]) -> String {
    run(Command::new("ip")
        .args(["netns", "exec", namespace, program])
        .args(args))
}

struct AppliedNetwork {
    db: PathBuf,
    name: String,
}

impl AppliedNetwork {
    fn new(db: &Path, name: &str, local_subnet: &str) -> Self {
        let network = Self {
            db: db.into(),
            name: name.into(),
        };
        let config = db.with_extension("toml");
        fs::write(
            &config,
            format!(
                r#"
[network]
name = "{name}"
cidr = "10.254.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "left"
cidr = "10.254.0.0/24"

[[subnets]]
name = "right"
cidr = "10.254.1.0/24"

[[policies]]
name = "left-to-right-icmp"
source = "left"
destination = "right"
protocol = "icmp"
action = "allow"
"#
            ),
        )
        .unwrap();
        run(network.command().arg("apply").arg(config));
        run(network
            .command()
            .args(["endpoint", "create", name, local_subnet, "workload"]));
        network
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vnet"));
        command.arg("--db").arg(&self.db);
        command
    }

    fn exec(&self, program: &str, args: &[&str]) -> String {
        namespace_exec(
            &vnet_dataplane::router_namespace_name(&self.name),
            program,
            args,
        )
    }

    fn workload_ns(&self) -> String {
        run(self
            .command()
            .args(["endpoint", "namespace", &self.name, "workload"]))
        .trim()
        .into()
    }
}

impl Drop for AppliedNetwork {
    fn drop(&mut self) {
        let _ = self
            .command()
            .args(["network", "delete", &self.name])
            .output();
    }
}

fn generate_key() -> PrivateKey {
    let output = Command::new("wg").arg("genkey").output().unwrap();
    assert!(output.status.success(), "wg genkey failed");
    PrivateKey::parse(String::from_utf8(output.stdout).unwrap().trim())
        .expect("wg genkey produced an invalid key")
}

#[test]
#[ignore = "requires root, nftables, iproute2, ping, wireguard-tools, and kernel WireGuard support"]
fn cli_reconciles_encrypted_connectivity_between_router_namespaces() {
    assert_eq!(
        run(Command::new("id").arg("-u")).trim(),
        "0",
        "this test requires root"
    );
    let dir = TestDirectory::new();
    // These local scopes differ because both test routers run on the same host.
    let suffix = std::process::id();
    let left_network = format!("overlay-left-{suffix}");
    let right_network = format!("overlay-right-{suffix}");
    let left_db = dir.0.join("left.db");
    let right_db = dir.0.join("right.db");
    let left_router = AppliedNetwork::new(&left_db, &left_network, "left");
    let right_router = AppliedNetwork::new(&right_db, &right_network, "right");
    let left_workload = left_router.workload_ns();
    let right_workload = right_router.workload_ns();

    let left_key = generate_key();
    let right_key = generate_key();
    let left_key_file = dir.0.join("left.key");
    let right_key_file = dir.0.join("right.key");
    write_key_file(&left_key_file, left_key.expose_secret(), 0o600);
    write_key_file(&right_key_file, right_key.expose_secret(), 0o600);

    // Reserve different root-namespace ports while preparing peer metadata.
    let sockets = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    let [left_endpoint, right_endpoint] = sockets
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let left_store = IdentityStore::open(left_db.with_extension("identity.db")).unwrap();
    let right_store = IdentityStore::open(right_db.with_extension("identity.db")).unwrap();
    for (network, store) in [(&left_network, &left_store), (&right_network, &right_store)] {
        enroll(store, network, "left", &left_key, "10.254.0.0/24");
        enroll_prefixes(
            store,
            network,
            "right",
            &right_key,
            &["10.254.1.0/24", "fd42:1::/64"],
        );
        store.set_endpoint("left", left_endpoint).unwrap();
        store.set_endpoint("right", right_endpoint).unwrap();
    }
    drop(sockets);

    let left_if = "vnet-wg0";
    let right_if = format!("vwg{suffix}");
    let reconcile_left = || {
        run(&mut overlay_command(
            &left_db,
            &left_network,
            "left",
            &left_key_file,
            &["192.0.2.7/32"],
            left_endpoint.port(),
        ));
    };
    let reconcile_right = || {
        run(overlay_command(
            &right_db,
            &right_network,
            "right",
            &right_key_file,
            &["192.0.2.8/32"],
            right_endpoint.port(),
        )
        .args(["--interface", &right_if]));
    };
    let check_workload_policy = || {
        let ping = |namespace: &str, destination: &str| {
            Command::new("ip")
                .args([
                    "netns",
                    "exec",
                    namespace,
                    "ping",
                    "-c",
                    "1",
                    "-W",
                    "1",
                    destination,
                ])
                .output()
                .unwrap()
        };
        let allowed = ping(&left_workload, "10.254.1.2");
        assert!(
            allowed.status.success(),
            "allowed workload ping failed: {}",
            String::from_utf8_lossy(&allowed.stdout)
        );
        let denied = ping(&right_workload, "10.254.0.2");
        assert_eq!(
            denied.status.code(),
            Some(1),
            "unexpected ping status for reverse flow"
        );
    };
    reconcile_left();
    reconcile_right();
    check_workload_policy();

    let snapshot = |router: &AppliedNetwork, interface: &str| {
        [
            router.exec("ip", &["-o", "address", "show", "dev", interface]),
            router.exec("ip", &["route", "show", "table", "254", "dev", interface]),
            router.exec("wg", &["show", interface, "allowed-ips"]),
            router.exec("wg", &["show", interface, "latest-handshakes"]),
        ]
    };
    let v6_route = || {
        left_router.exec(
            "ip",
            &[
                "-6",
                "route",
                "show",
                "dev",
                left_if,
                "exact",
                "fd42:1::/64",
            ],
        )
    };
    assert!(v6_route().contains("fd42:1::/64"));
    let left_before = snapshot(&left_router, left_if);
    let right_before = snapshot(&right_router, &right_if);
    assert!(left_before[0].contains("192.0.2.7/32"));
    assert!(right_before[0].contains("192.0.2.8/32"));
    let left_allowed: Vec<_> = left_before[2].split_whitespace().collect();
    assert_eq!(left_allowed[0], right_key.public_key().as_str());
    assert_eq!(
        left_allowed[1..]
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        ["10.254.1.0/24", "fd42:1::/64"].into()
    );
    assert_eq!(
        right_before[2].trim(),
        format!("{}\t10.254.0.0/24", left_key.public_key())
    );
    for state in [&left_before, &right_before] {
        assert!(
            state[3]
                .split_whitespace()
                .last()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
    }

    reconcile_left();
    reconcile_right();
    assert_eq!(left_before, snapshot(&left_router, left_if));
    assert_eq!(right_before, snapshot(&right_router, &right_if));
    check_workload_policy();

    left_router.exec("ip", &["link", "set", "dev", left_if, "down"]);
    reconcile_left();
    check_workload_policy();

    // Recover a legacy direct route and a tagged route after peer loss.
    left_router.exec(
        "ip",
        &[
            "route",
            "del",
            "10.254.1.0/24",
            "dev",
            left_if,
            "proto",
            "242",
            "metric",
            "4242",
        ],
    );
    left_router.exec(
        "ip",
        &[
            "route",
            "add",
            "10.254.1.0/24",
            "dev",
            left_if,
            "proto",
            "boot",
        ],
    );
    left_router.exec(
        "wg",
        &[
            "set",
            left_if,
            "peer",
            right_key.public_key().as_str(),
            "remove",
        ],
    );
    reconcile_left();
    check_workload_policy();
    assert!(v6_route().contains("fd42:1::/64"));

    // Revoke a live dual-stack peer on the left. On the right, revoke after
    // the kernel lost its peer and verify the tagged orphan is removed.
    right_router.exec(
        "wg",
        &[
            "set",
            &right_if,
            "peer",
            left_key.public_key().as_str(),
            "remove",
        ],
    );
    right_store.revoke("left").unwrap();
    reconcile_right();
    assert!(
        right_router
            .exec(
                "ip",
                &["route", "show", "dev", &right_if, "exact", "10.254.0.0/24"]
            )
            .is_empty()
    );
    left_store.revoke("right").unwrap();
    reconcile_left();
    assert!(
        left_router
            .exec("wg", &["show", left_if, "peers"])
            .is_empty()
    );
    let remaining_routes =
        left_router.exec("ip", &["route", "show", "table", "254", "dev", left_if]);
    let remaining_prefixes: Vec<_> = remaining_routes
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(remaining_prefixes.is_empty());
    assert!(v6_route().is_empty());
}

#[test]
#[ignore = "requires root, nftables, iproute2, wireguard-tools, and kernel WireGuard support"]
fn cli_preserves_workload_route_when_remote_authorization_conflicts() {
    let dir = TestDirectory::new();
    let db = dir.0.join("conflict.db");
    let network = format!("overlay-conflict-{}", std::process::id());
    let _applied = AppliedNetwork::new(&db, &network, "left");
    let router = vnet_dataplane::router_namespace_name(&network);
    let workload_route =
        || run(Command::new("ip").args(["-n", &router, "route", "show", "exact", "10.254.0.2/32"]));
    let before = workload_route();
    assert!(before.contains("dev "), "missing local endpoint route");
    let store = IdentityStore::open(db.with_extension("identity.db")).unwrap();
    let key = generate_key();
    enroll(&store, &network, "local", &key, "10.254.9.0/24");
    enroll(&store, &network, "remote", &generate_key(), "10.254.0.2/32");
    let key_file = dir.0.join("local.key");
    write_key_file(&key_file, key.expose_secret(), 0o600);
    let output = overlay_command(&db, &network, "local", &key_file, &["10.254.9.7/32"], 51820)
        .output()
        .unwrap();
    assert_overlay_error(output, "10.254.0.2/32");
    assert_eq!(workload_route(), before);
    assert!(
        run(Command::new("ip").args(["netns", "exec", &router, "wg", "show", "interfaces"]))
            .trim()
            .is_empty()
    );
}

// Reconcile an enrolled local node with no authorized remote peers.
fn with_orphan_routes(label: &str, check: impl FnOnce(&RouterNamespace, &str, Command)) {
    let dir = TestDirectory::new();
    let db = dir.0.join("orphan.db");
    let network = format!("overlay-{label}-{}", std::process::id());
    let router = RouterNamespace::new(&network);
    apply_network(&db, &network);
    let key = generate_key();
    let store = IdentityStore::open(db.with_extension("identity.db")).unwrap();
    enroll(&store, &network, "local", &key, "10.254.9.0/24");
    let key_file = dir.0.join("local.key");
    write_key_file(&key_file, key.expose_secret(), 0o600);
    let interface = "vnet-wg0";
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut command = overlay_command(&db, &network, "local", &key_file, &["10.254.9.1/32"], port);
    run(&mut command);
    check(&router, interface, command);
}

#[test]
#[ignore = "requires root, iproute2, wireguard-tools, and kernel WireGuard support"]
fn route_ownership_removes_only_tagged_ipv6_orphan() {
    with_orphan_routes("v6", |router, interface, mut command| {
        let prefix = "fd42:1::/64";
        for (protocol, metric) in [("static", "17"), ("242", "4242")] {
            router.exec(
                "ip",
                &[
                    "-6", "route", "add", prefix, "dev", interface, "proto", protocol, "metric",
                    metric,
                ],
            );
        }
        let show = |protocol| {
            router.exec(
                "ip",
                &[
                    "-6", "route", "show", "dev", interface, "proto", protocol, "exact", prefix,
                ],
            )
        };
        let foreign = show("static");
        assert!(foreign.contains("metric 17"));
        assert!(show("242").contains("metric 4242"));
        run(&mut command);
        assert!(show("242").is_empty());
        assert_eq!(show("static"), foreign);
    });
}

fn assert_ambiguous_cleanup(
    router: &RouterNamespace,
    interface: &str,
    prefix: &str,
    command: &mut Command,
    snapshot: impl Fn() -> String,
) {
    let before = snapshot();
    let context = OverlayContext::new(
        InterfaceName::new(interface).unwrap(),
        Some(NamespaceName::new(&router.0).unwrap()),
        254,
    )
    .with_socket_namespace(vnet_overlay::SocketNamespace::Root)
    .with_owner(vnet_overlay::NodeIdentity::new("local").unwrap());
    let mut backend = LinuxBackend::new();
    let state = backend.inspect(&context).unwrap();
    let route = state
        .routes
        .iter()
        .find(|r| r.prefix.to_string() == prefix)
        .unwrap();
    assert!(state.ambiguous_routes.contains(route));
    assert!(
        backend
            .remove_route(&context, route)
            .unwrap_err()
            .to_string()
            .contains("ambiguous")
    );
    assert_eq!(snapshot(), before);
    assert_overlay_error(command.output().unwrap(), "ambiguous");
    assert_eq!(snapshot(), before);
}

#[test]
#[ignore = "requires root, iproute2, wireguard-tools, and kernel WireGuard support"]
fn route_ownership_ambiguous_ipv6_gateway_preserves_all_candidates() {
    with_orphan_routes("v6-gateway", |router, interface, mut command| {
        let prefix = "fd42:2::/64";
        router.exec(
            "ip",
            &["-6", "addr", "add", "fd42::1/64", "dev", interface, "nodad"],
        );
        for destination in ["fd42:1::/64", prefix] {
            router.exec(
                "ip",
                &[
                    "-6",
                    "route",
                    "add",
                    destination,
                    "dev",
                    interface,
                    "proto",
                    "242",
                    "metric",
                    "4242",
                ],
            );
        }
        router.exec(
            "ip",
            &[
                "-6", "route", "append", prefix, "via", "fd42::2", "dev", interface, "proto",
                "242", "metric", "4242",
            ],
        );
        let snapshot = || {
            router.exec(
                "ip",
                &["-6", "route", "show", "dev", interface, "proto", "242"],
            )
        };
        let before = snapshot();
        assert_eq!(before.lines().count(), 3);
        assert!(before.contains("via fd42::2"));
        assert_ambiguous_cleanup(router, interface, prefix, &mut command, snapshot);
    });
}

#[test]
#[ignore = "requires root, iproute2, wireguard-tools, and kernel WireGuard support"]
fn route_ownership_selector_ipv6_object_on_another_device_stops_cleanup() {
    with_orphan_routes("nh6", |router, interface, mut command| {
        let prefix = "fd42:2::/64";
        router.exec("ip", &["link", "add", "other", "type", "dummy"]);
        router.exec("ip", &["link", "set", "other", "up"]);
        router.exec(
            "ip",
            &["-6", "addr", "add", "fd42::1/64", "dev", "other", "nodad"],
        );
        router.exec(
            "ip",
            &[
                "-6", "nexthop", "add", "id", "7", "via", "fd42::2", "dev", "other",
            ],
        );
        for destination in ["fd42:1::/64", prefix] {
            router.exec(
                "ip",
                &[
                    "-6",
                    "route",
                    "add",
                    destination,
                    "dev",
                    interface,
                    "proto",
                    "242",
                    "metric",
                    "4242",
                ],
            );
        }
        router.exec(
            "ip",
            &[
                "-6", "route", "append", prefix, "nhid", "7", "proto", "242", "metric", "4242",
            ],
        );
        let snapshot = || router.exec("ip", &["-6", "-d", "-j", "route", "show", "proto", "242"]);
        let before = snapshot();
        let rows: Vec<serde_json::Value> = serde_json::from_str(&before).unwrap();
        assert_eq!(rows.len(), 3);
        assert!(
            rows.iter()
                .any(|row| row["nhid"] == 7 && row["dev"] == "other"),
            "expected expanded nexthop in {before}"
        );
        assert_ambiguous_cleanup(router, interface, prefix, &mut command, snapshot);
    });
}

#[test]
#[ignore = "requires root, iproute2, wireguard-tools, and kernel WireGuard support"]
fn route_ownership_selector_ipv4_scope_preserves_gateway_and_removes_direct_route() {
    with_orphan_routes("scope4", |router, interface, mut command| {
        let prefix = "10.254.2.0/24";

        router.exec(
            "ip",
            &[
                "route",
                "add",
                prefix,
                "via",
                "10.253.0.2",
                "dev",
                interface,
                "onlink",
                "proto",
                "242",
                "metric",
                "4242",
            ],
        );
        router.exec(
            "ip",
            &[
                "route", "append", prefix, "dev", interface, "scope", "link", "proto", "242",
                "metric", "4242",
            ],
        );
        let show = |scope| {
            router.exec(
                "ip",
                &["-4", "route", "show", "scope", scope, "exact", prefix],
            )
        };
        let gateway = show("global");
        assert!(gateway.contains("via 10.253.0.2"));
        assert!(show("link").contains(prefix));
        run(&mut command);
        assert_eq!(show("global"), gateway);
        assert!(show("link").is_empty());
    });
}

#[test]
#[ignore = "requires root, iproute2, wireguard-tools, and kernel WireGuard support"]
fn route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates() {
    with_orphan_routes("v4", |router, interface, mut command| {
        let prefix = "10.254.3.0/24";
        let key = generate_key().public_key();
        router.exec(
            "wg",
            &[
                "set",
                interface,
                "peer",
                key.as_str(),
                "allowed-ips",
                prefix,
            ],
        );
        router.exec(
            "ip",
            &[
                "route", "add", prefix, "dev", interface, "proto", "boot", "metric", "0",
            ],
        );
        let context = OverlayContext::new(
            InterfaceName::new(interface).unwrap(),
            Some(NamespaceName::new(&router.0).unwrap()),
            254,
        )
        .with_socket_namespace(vnet_overlay::SocketNamespace::Root)
        .with_owner(vnet_overlay::NodeIdentity::new("local").unwrap());
        let mut backend = LinuxBackend::new();
        let legacy = backend
            .inspect(&context)
            .unwrap()
            .routes
            .pop_first()
            .unwrap();
        router.exec(
            "ip",
            &[
                "route", "add", prefix, "tos", "0x10", "dev", interface, "proto", "boot", "metric",
                "17",
            ],
        );
        router.exec(
            "ip",
            &[
                "route",
                "add",
                "10.254.2.0/24",
                "dev",
                interface,
                "proto",
                "242",
                "metric",
                "4242",
            ],
        );
        let snapshot = || router.exec("ip", &["-4", "route", "show", "dev", interface]);
        let before = snapshot();
        assert_eq!(before.lines().count(), 3);
        // A candidate inspected before the competing route arrived is also protected.
        assert!(
            backend
                .remove_route(&context, &legacy)
                .unwrap_err()
                .to_string()
                .contains("ambiguous")
        );
        assert_eq!(snapshot(), before);
        assert_overlay_error(command.output().unwrap(), "ambiguous");
        assert_eq!(snapshot(), before);
        assert!(
            router
                .exec("wg", &["show", interface, "peers"])
                .trim()
                .is_empty()
        );
        assert_overlay_error(command.output().unwrap(), "ambiguous");
        assert_eq!(snapshot(), before);
        router.exec(
            "ip",
            &[
                "route", "del", prefix, "tos", "0x10", "dev", interface, "proto", "boot", "metric",
                "17",
            ],
        );
        run(&mut command);
        assert!(snapshot().trim().is_empty());
    });
}

#[test]
#[ignore = "requires root, iproute2 and WireGuard"]
fn legacy_cleanup_receipt_retries_after_revocation_and_preserves_replacement() {
    with_orphan_routes("retry", |router, interface, mut command| {
        let owned = "10.254.3.0/24";
        let changed = "10.254.4.0/24";
        let local_conflict = "10.254.9.0/24";
        let key = generate_key().public_key();
        router.exec(
            "wg",
            &[
                "set",
                interface,
                "peer",
                key.as_str(),
                "allowed-ips",
                &format!("{owned},{changed}"),
            ],
        );
        let route = |verb: &str, prefix: &str, proto: &str| {
            router.exec(
                "ip",
                &["route", verb, prefix, "dev", interface, "proto", proto],
            )
        };
        for prefix in [owned, changed] {
            route("add", prefix, "boot");
        }
        router.exec("ip", &["route", "add", "blackhole", local_conflict]);
        assert_overlay_error(command.output().unwrap(), "10.254.9.1");
        assert!(
            router
                .exec("wg", &["show", interface, "peers"])
                .trim()
                .is_empty()
        );
        let show = |p: &str| router.exec("ip", &["route", "show", "exact", p]);
        assert!(!show(owned).is_empty());
        route("del", changed, "boot");
        route("add", changed, "static");
        let replacement = show(changed);
        router.exec("ip", &["route", "del", "blackhole", local_conflict]);
        run(&mut command);
        assert!(
            show(owned).is_empty(),
            "the verified legacy route survived a retry"
        );
        assert_eq!(show(changed), replacement);
        // Once the original row is gone, its receipt cannot claim a future lookalike.
        route("del", changed, "static");
        for prefix in [changed, owned] {
            route("add", prefix, "boot");
        }
        run(&mut command);
        assert!(!show(owned).is_empty());
        assert!(!show(changed).is_empty());
    });
}

#[test]
#[ignore = "requires root, iproute2 and WireGuard"]
fn exact_delete_refresh_forgets_only_absent_or_changed_legacy_claims() {
    with_orphan_routes("exact-retry", |router, interface, mut command| {
        let gone = "10.254.2.0/24";
        let changed = "10.254.3.0/24";
        let retained = "10.254.4.0/24";
        let key = generate_key().public_key();
        router.exec(
            "wg",
            &[
                "set",
                interface,
                "peer",
                key.as_str(),
                "allowed-ips",
                &[gone, changed, retained].join(","),
            ],
        );
        let route = |verb: &str, prefix: &str, proto: &str| {
            router.exec(
                "ip",
                &["route", verb, prefix, "dev", interface, "proto", proto],
            )
        };
        for prefix in [gone, changed, retained] {
            route("add", prefix, "boot");
        }
        let context = OverlayContext::new(
            InterfaceName::new(interface).unwrap(),
            Some(NamespaceName::new(&router.0).unwrap()),
            254,
        )
        .with_socket_namespace(vnet_overlay::SocketNamespace::Root)
        .with_owner(vnet_overlay::NodeIdentity::new("local").unwrap());
        let mut backend = LinuxBackend::new();
        let claims = backend.inspect(&context).unwrap().routes;
        assert_eq!(claims.len(), 3);
        backend.retain_legacy_routes(&context, &claims).unwrap();
        backend.remove_peer(&context, &key).unwrap();
        route("del", gone, "boot");
        route("del", changed, "boot");
        route("add", changed, "static");
        for claim in &claims {
            if claim.prefix != retained.parse().unwrap() {
                assert!(
                    backend
                        .remove_route(&context, claim)
                        .unwrap_err()
                        .to_string()
                        .contains("changed")
                );
            }
        }
        let show = |prefix: &str| router.exec("ip", &["route", "show", "exact", prefix]);
        assert!(show(changed).contains("proto static"));
        // Restore the original attributes before any full inspection.
        route("del", changed, "static");
        route("add", gone, "boot");
        route("add", changed, "boot");
        run(&mut command);
        assert!(
            !show(gone).is_empty(),
            "an observed absence must retire the claim"
        );
        assert!(
            !show(changed).is_empty(),
            "an observed replacement must retire the claim"
        );
        assert!(
            show(retained).is_empty(),
            "the other pending claim must survive"
        );
    });
}

#[test]
#[ignore = "requires root, iproute2 and WireGuard"]
fn legacy_cleanup_receipt_rejects_malformed_or_foreign_entries_before_revocation() {
    with_orphan_routes("receipt", |router, interface, mut command| {
        let prefix = "10.254.3.0/24";
        let peer = generate_key().public_key();
        router.exec(
            "wg",
            &[
                "set",
                interface,
                "peer",
                peer.as_str(),
                "allowed-ips",
                prefix,
            ],
        );
        router.exec(
            "ip",
            &["route", "add", prefix, "dev", interface, "proto", "boot"],
        );
        let path =
            Path::new("/run/vnet-overlay-owners").join(format!("ns-{}.membership", router.0));
        let mut receipt: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for pending in [
            serde_json::json!(null),
            serde_json::json!([{
                "prefix":prefix, "table":254, "device":"another0", "protocol":"3", "metric":null,
                "route_type":"unicast", "scope":"link"
            }]),
        ] {
            receipt["pending_legacy_cleanup"] = pending;
            fs::write(&path, serde_json::to_vec(&receipt).unwrap()).unwrap();
            assert_overlay_error(command.output().unwrap(), "cleanup");
            assert_eq!(
                router.exec("wg", &["show", interface, "peers"]).trim(),
                peer.as_str()
            );
            assert!(
                !router
                    .exec("ip", &["route", "show", "exact", prefix])
                    .is_empty()
            );
        }
    });
}

struct RootInterface(String);

impl RootInterface {
    fn new(name: String) -> Self {
        run(Command::new("ip").args(["link", "add", "dev", &name, "type", "wireguard"]));
        Self(name)
    }
}

impl Drop for RootInterface {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", "dev", &self.0])
            .output();
    }
}

#[test]
#[ignore = "requires root, iproute2, wireguard-tools, and kernel WireGuard support"]
fn cli_preserves_an_existing_root_interface_with_the_requested_name() {
    assert_eq!(
        run(Command::new("id").arg("-u")).trim(),
        "0",
        "this test requires root"
    );
    let dir = TestDirectory::new();
    let db = dir.0.join("vnet.db");
    let key_file = dir.0.join("node-a.key");
    let suffix = std::process::id();
    let network = format!("overlay-root-{suffix}");
    let router = RouterNamespace::new(&network);
    let root_interface = RootInterface::new(format!("vwguard{suffix}"));
    let root_state = || {
        ["public-key", "listen-port"]
            .map(|field| run(Command::new("wg").args(["show", &root_interface.0, field])))
    };
    let before = root_state();
    apply_network(&db, &network);
    write_key_file(&key_file, KEY, 0o600);
    let store = IdentityStore::open(db.with_extension("identity.db")).unwrap();
    enroll(
        &store,
        &network,
        "node-a",
        &PrivateKey::parse(KEY).unwrap(),
        "10.254.0.0/24",
    );
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let output = overlay_command(&db, &network, "node-a", &key_file, &["10.254.0.7/32"], port)
        .args(["--interface", &root_interface.0])
        .output()
        .unwrap();

    assert_overlay_error(output, "already exists in the root namespace");
    assert_eq!(before, root_state());
    assert!(router.exec("wg", &["show", "interfaces"]).trim().is_empty());
}

#[test]
#[ignore = "requires root, iproute2, wireguard-tools, and kernel WireGuard support"]
fn cli_rolls_back_new_interface_when_wireguard_setup_cannot_start() {
    assert_eq!(
        run(Command::new("id").arg("-u")).trim(),
        "0",
        "this test requires root"
    );
    let dir = TestDirectory::new();
    let db = dir.0.join("vnet.db");
    let key_file = dir.0.join("node-a.key");
    let network = format!("overlay-retry-{}", std::process::id());
    let router = RouterNamespace::new(&network);
    // Even a failed rollback is isolated from the host's interfaces.
    let underlay = RouterNamespace::new(&format!("{network}-underlay"));
    apply_network(&db, &network);
    write_key_file(&key_file, KEY, 0o600);
    let store = IdentityStore::open(db.with_extension("identity.db")).unwrap();
    enroll(
        &store,
        &network,
        "node-a",
        &PrivateKey::parse(KEY).unwrap(),
        "10.254.0.0/24",
    );

    let path_without_wg = dir.0.join("bin");
    fs::create_dir(&path_without_wg).unwrap();
    let ip = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|dir| dir.join("ip"))
        .find(|path| path.is_file())
        .unwrap()
        .canonicalize()
        .unwrap();
    symlink(&ip, path_without_wg.join("ip")).unwrap();

    let vnet = overlay_command(
        &db,
        &network,
        "node-a",
        &key_file,
        &["10.254.0.7/32"],
        51820,
    );
    let reconcile_from_underlay = || {
        let mut command = Command::new(&ip);
        command
            .args(["netns", "exec", &underlay.0])
            .arg(vnet.get_program())
            .args(vnet.get_args());
        command
    };
    assert_overlay_error(
        reconcile_from_underlay().output().unwrap(),
        "root network namespace",
    );
    let mut retry = overlay_command(
        &db,
        &network,
        "node-a",
        &key_file,
        &["10.254.0.7/32"],
        51820,
    );
    let output = retry.env("PATH", &path_without_wg).output().unwrap();
    assert_overlay_error(output, "No such file or directory");
    assert!(
        underlay
            .exec("wg", &["show", "interfaces"])
            .trim()
            .is_empty()
    );
    assert!(router.exec("wg", &["show", "interfaces"]).trim().is_empty());

    retry.env("PATH", std::env::var_os("PATH").unwrap());
    run(&mut retry);
    assert_eq!(
        router.exec("wg", &["show", "interfaces"]).trim(),
        "vnet-wg0"
    );
}

struct TestOverlay {
    dir: TestDirectory,
    db: PathBuf,
    network: String,
    router: RouterNamespace,
    store: IdentityStore,
    port: u16,
}
impl TestOverlay {
    fn new(label: &str) -> Self {
        let dir = TestDirectory::new();
        let db = dir.0.join("vnet.db");
        let network = format!("{label}-{}", std::process::id());
        let router = RouterNamespace::new(&network);
        apply_network(&db, &network);
        let key = generate_key();
        write_key_file(&dir.0.join("local.key"), key.expose_secret(), 0o600);
        let store = IdentityStore::open(db.with_extension("identity.db")).unwrap();
        enroll(&store, &network, "local", &key, "10.0.0.1/32");
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        Self {
            dir,
            db,
            network,
            router,
            store,
            port,
        }
    }
    fn command(&self, addresses: &[&str]) -> Command {
        overlay_command(
            &self.db,
            &self.network,
            "local",
            &self.dir.0.join("local.key"),
            addresses,
            self.port,
        )
    }
}
#[test]
#[ignore = "requires root, iproute2 and WireGuard"]
fn final_preserves_unowned_tenant_interface() {
    let test = TestOverlay::new("foreign");
    test.router
        .exec("ip", &["link", "add", "vnet-wg0", "type", "wireguard"]);
    let before = test
        .router
        .exec("ip", &["-j", "link", "show", "dev", "vnet-wg0"]);
    assert_overlay_error(
        test.command(&["192.0.2.1/32"]).output().unwrap(),
        "ownership",
    );
    assert_eq!(
        test.router
            .exec("ip", &["-j", "link", "show", "dev", "vnet-wg0"]),
        before
    );
}

#[test]
#[ignore = "requires root, iproute2 and WireGuard"]
fn final_secondary_converges() {
    let test = TestOverlay::new("secondary");
    run(&mut test.command(&["192.0.2.1/24", "192.0.2.2/24", "192.0.2.3/24"]));
    test.router.exec(
        "sysctl",
        &[
            "-qw",
            "net.ipv4.conf.all.promote_secondaries=0",
            "net.ipv4.conf.vnet-wg0.promote_secondaries=0",
        ],
    );
    run(&mut test.command(&["192.0.2.2/24"]));
    assert!(
        test.router
            .exec("ip", &["-o", "address", "show", "dev", "vnet-wg0"])
            .contains("192.0.2.2/24")
    );
}

#[test]
#[ignore = "requires root, iproute2 and WireGuard"]
fn final_self_revocation_closes_owned_tunnel() {
    let test = TestOverlay::new("self-revoke");
    run(&mut test.command(&["192.0.2.2/24"]));
    // Local revocation needs only the independently verified interface
    // creation record, even if the route cleanup journal is unreadable.
    let path =
        Path::new("/run/vnet-overlay-owners").join(format!("ns-{}.membership", test.router.0));
    let mut record: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    record["pending_legacy_cleanup"] = serde_json::Value::Null;
    fs::write(path, serde_json::to_vec(&record).unwrap()).unwrap();
    test.store.revoke("local").unwrap();
    assert_overlay_error(
        test.command(&["192.0.2.2/24"])
            .args(["--interface", "different"])
            .output()
            .unwrap(),
        "not an active member",
    );
    assert!(
        test.router
            .exec("wg", &["show", "interfaces"])
            .trim()
            .is_empty()
    );
}

#[test]
#[ignore = "requires root, iproute2 and WireGuard"]
fn final_concurrent_reconciliations_read_authorization_in_writer_order() {
    use std::{
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };
    let test = TestOverlay::new("serialize");
    let mut cmd = test.command(&["192.0.2.2/24"]);
    run(&mut cmd);
    let real_ip = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|p| p.join("ip"))
        .find(|p| p.is_file())
        .unwrap();
    // Hold the first reconcile at its first kernel inspection, after it read authorization.
    let gate = test.dir.0.join("ip");
    fs::write(
        &gate,
        r#"#!/bin/sh
if mkdir "$VNET_TEST_DIR/ready" 2>/dev/null; then
    n=0
    while [ ! -e "$VNET_TEST_DIR/release" ]; do
        [ "$n" -lt 500 ] || exit 71
        n=$((n+1))
        sleep 0.02
    done
fi
exec "$VNET_TEST_IP" "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&gate, Permissions::from_mode(0o700)).unwrap();
    let mut paths = vec![test.dir.0.clone()];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let mut first = test
        .command(&["192.0.2.2/24"])
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env("VNET_TEST_DIR", &test.dir.0)
        .env("VNET_TEST_IP", real_ip)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !test.dir.0.join("ready").exists() {
        assert!(
            Instant::now() < deadline,
            "first reconcile never reached kernel inspection"
        );
        thread::sleep(Duration::from_millis(10));
    }
    test.store.revoke("local").unwrap();
    let mut second = cmd.stderr(Stdio::piped()).spawn().unwrap();
    thread::sleep(Duration::from_millis(250));
    let blocked = second.try_wait().unwrap().is_none();
    fs::write(test.dir.0.join("release"), "").unwrap();
    assert!(first.wait().unwrap().success());
    let outcome = second.wait_with_output().unwrap();
    assert!(blocked, "second reconcile bypassed the active writer");
    assert_overlay_error(outcome, "not an active member");
    assert!(
        test.router
            .exec("wg", &["show", "interfaces"])
            .trim()
            .is_empty()
    );
}

#[test]
#[ignore = "requires root, iproute2 and WireGuard"]
fn final_ipv6_mixed_protocol_multipath_is_preserved() {
    with_orphan_routes("siblings", |router, interface, mut command| {
        let prefix = "fd42:7::/64";
        router.exec(
            "ip",
            &["-6", "addr", "add", "fd42::1/64", "dev", interface, "nodad"],
        );
        for (gateway, proto) in [("fd42::2", "static"), ("fd42::3", "242")] {
            router.exec(
                "ip",
                &[
                    "-6", "route", "append", prefix, "via", gateway, "dev", interface, "metric",
                    "4242", "proto", proto,
                ],
            );
        }
        router.exec(
            "ip",
            &[
                "-6", "route", "append", prefix, "dev", interface, "metric", "4242", "proto", "242",
            ],
        );
        let snapshot = || router.exec("ip", &["-N", "-j", "-6", "route", "show", "exact", prefix]);
        let before = snapshot();
        let rows: Vec<serde_json::Value> = serde_json::from_str(&before).unwrap();
        assert!(
            rows.iter()
                .any(|r| r["protocol"] == "4"
                    && r["nexthops"].as_array().is_some_and(|h| h.len() == 2)),
            "{before}"
        );
        assert_ambiguous_cleanup(router, interface, prefix, &mut command, snapshot);
    });
}

#[test]
#[ignore = "requires root, nftables, ping, iproute2 and WireGuard"]
fn final_two_overlapping_tenants_and_conflicted_peer_revocation() {
    let dir = TestDirectory::new();
    let databases = ["left.db", "right.db"].map(|name| dir.0.join(name));
    let stores = databases
        .each_ref()
        .map(|db| IdentityStore::open(db.with_extension("identity.db")).unwrap());
    let nodes = ["left", "right"];
    let workload_addresses = ["10.254.0.2", "10.254.1.2"];
    let mut pairs = Vec::new();
    for tenant in ["blue", "green"] {
        let keys = [generate_key(), generate_key()];
        let sockets = [0, 1].map(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
        let endpoints = sockets.each_ref().map(|s| s.local_addr().unwrap());
        let names = nodes.map(|n| format!("{tenant}-{n}-{}", std::process::id()));
        let routers = [0, 1].map(|i| AppliedNetwork::new(&databases[i], &names[i], nodes[i]));
        for (index, store) in stores.iter().enumerate() {
            for n in 0..2 {
                enroll(
                    store,
                    &names[index],
                    nodes[n],
                    &keys[n],
                    &format!("{}/32", workload_addresses[n]),
                );
                store
                    .set_membership_endpoint(Some(&names[index]), nodes[n], endpoints[n])
                    .unwrap();
            }
        }
        drop(sockets);
        let commands = [0, 1].map(|i| {
            let key = dir.0.join(format!("{tenant}-{i}.key"));
            write_key_file(&key, keys[i].expose_secret(), 0o600);
            let mut cmd = overlay_command(
                &databases[i],
                &names[i],
                nodes[i],
                &key,
                &["192.0.2.10/32"],
                endpoints[i].port(),
            );
            run(&mut cmd);
            assert_eq!(
                routers[i].exec("wg", &["show", "vnet-wg0", "peers"]).trim(),
                keys[1 - i].public_key().as_str()
            );
            cmd
        });
        pairs.push((routers, commands));
    }
    let ping = |router: &AppliedNetwork| {
        Command::new("ip")
            .args([
                "netns",
                "exec",
                &router.workload_ns(),
                "ping",
                "-c",
                "1",
                "-W",
                "1",
                workload_addresses[1],
            ])
            .output()
            .unwrap()
    };
    for (routers, _) in &pairs {
        assert!(ping(&routers[0]).status.success());
        assert!(
            !routers[1]
                .exec("wg", &["show", "vnet-wg0", "latest-handshakes"])
                .trim()
                .ends_with("\t0")
        );
    }
    let (routers, commands) = &mut pairs[0];
    enroll(
        &stores[0],
        &routers[0].name,
        "conflict",
        &generate_key(),
        "10.254.8.1/32",
    );
    // The added peer overlaps a protected tenant route independently of the removed peer.
    routers[0].exec(
        "ip",
        &["route", "add", "blackhole", "10.254.8.1/32", "metric", "70"],
    );
    // Node revocation affects every one of this database's memberships. The green
    // router keeps its prior configuration until its own manual reconcile.
    stores[0].revoke("right").unwrap();
    assert_overlay_error(commands[0].output().unwrap(), "10.254.8.1/32");
    assert!(
        routers[0]
            .exec("wg", &["show", "vnet-wg0", "peers"])
            .is_empty()
    );
    assert_eq!(ping(&routers[0]).status.code(), Some(1));
    assert!(
        routers[0]
            .exec("ip", &["route", "show", "exact", "10.254.8.1/32"])
            .contains("blackhole")
    );
}
