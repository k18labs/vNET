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
use vnet_overlay::PrivateKey;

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
            dns: None,
            gateway: None,
        })
        .unwrap();
}

fn enroll(store: &IdentityStore, network: &str, identity: &str, key: &PrivateKey, prefix: &str) {
    let token = store
        .issue_enrollment(network, identity, &[prefix.parse().unwrap()], 200)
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
        run(Command::new("ip")
            .args(["netns", "exec", &self.0, program])
            .args(args))
    }
}

impl Drop for RouterNamespace {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", &self.0]).status();
    }
}

fn generate_key() -> PrivateKey {
    let output = Command::new("wg").arg("genkey").output().unwrap();
    assert!(output.status.success(), "wg genkey failed");
    PrivateKey::parse(String::from_utf8(output.stdout).unwrap().trim())
        .expect("wg genkey produced an invalid key")
}

#[test]
#[ignore = "requires root, iproute2, ping, wireguard-tools, and kernel WireGuard support"]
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
    let left_router = RouterNamespace::new(&left_network);
    let right_router = RouterNamespace::new(&right_network);
    let left_db = dir.0.join("left.db");
    let right_db = dir.0.join("right.db");
    apply_network(&left_db, &left_network);
    apply_network(&right_db, &right_network);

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
        enroll(store, network, "right", &right_key, "10.254.1.0/24");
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
            &["10.254.0.7/24"],
            left_endpoint.port(),
        ));
    };
    let reconcile_right = || {
        run(overlay_command(
            &right_db,
            &right_network,
            "right",
            &right_key_file,
            &["10.254.1.8/24"],
            right_endpoint.port(),
        )
        .args(["--interface", &right_if]));
    };
    let ping_both_ways = || {
        left_router.exec(
            "ping",
            &["-c", "1", "-W", "3", "-I", "10.254.0.7", "10.254.1.8"],
        );
        right_router.exec(
            "ping",
            &["-c", "1", "-W", "3", "-I", "10.254.1.8", "10.254.0.7"],
        );
    };
    reconcile_left();
    reconcile_right();
    ping_both_ways();

    let snapshot = |router: &RouterNamespace, interface: &str| {
        [
            router.exec("ip", &["-o", "address", "show", "dev", interface]),
            router.exec("ip", &["route", "show", "table", "254", "dev", interface]),
            router.exec("wg", &["show", interface, "allowed-ips"]),
            router.exec("wg", &["show", interface, "latest-handshakes"]),
        ]
    };
    let left_before = snapshot(&left_router, left_if);
    let right_before = snapshot(&right_router, &right_if);
    assert!(left_before[0].contains("10.254.0.7/24"));
    assert!(right_before[0].contains("10.254.1.8/24"));
    assert_eq!(
        left_before[2].trim(),
        format!("{}\t10.254.1.0/24", right_key.public_key())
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
    ping_both_ways();

    left_router.exec("ip", &["link", "set", "dev", left_if, "down"]);
    reconcile_left();
    ping_both_ways();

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
    assert_eq!(remaining_prefixes, ["10.254.0.0/24"]);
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
    let output = reconcile_from_underlay()
        .env("PATH", &path_without_wg)
        .output()
        .unwrap();
    assert_overlay_error(output, "No such file or directory");
    assert!(
        underlay
            .exec("wg", &["show", "interfaces"])
            .trim()
            .is_empty()
    );
    assert!(router.exec("wg", &["show", "interfaces"]).trim().is_empty());

    run(&mut reconcile_from_underlay());
    assert_eq!(
        router.exec("wg", &["show", "interfaces"]).trim(),
        "vnet-wg0"
    );
}
