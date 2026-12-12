#![cfg(target_os = "linux")]

use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::Write,
    net::UdpSocket,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Mutex, Once, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
use vnet_identity::IdentityStore;
use vnet_overlay::PrivateKey;

const LOCAL_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const REMOTE_KEY: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "vnet-ipv6-overlay-test-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o2770).create(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o2770)).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn write_key(path: &Path, key: &str) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(key.as_bytes()).unwrap();
    file.set_permissions(Permissions::from_mode(0o600)).unwrap();
}

struct Network {
    db: PathBuf,
    name: String,
}

impl Network {
    fn new(db: &Path, name: &str, local_subnet: &str) -> (Self, String) {
        let network = Self {
            db: db.into(),
            name: name.into(),
        };
        let config = db.with_extension("toml");
        fs::write(
            &config,
            format!(
                r#"
schema_version = 1

[network]
name = "{name}"
cidr = "fd42:1::/32"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "left"
cidr = "fd42:1:1::/64"

[[subnets]]
name = "right"
cidr = "fd42:1:2::/64"

[[policies]]
name = "left-to-right-icmpv6"
source = "left"
destination = "right"
protocol = "icmp"
action = "allow"
"#
            ),
        )
        .unwrap();
        run(network.command().arg("apply").arg(config));
        let output =
            run(network
                .command()
                .args(["endpoint", "create", name, local_subnet, "workload"]));
        let address = serde_json::from_str::<serde_json::Value>(&output).unwrap()["address"]
            .as_str()
            .unwrap()
            .to_owned();
        (network, address)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vnet"));
        command.arg("--db").arg(&self.db).env(
            "VNET_PUBLICATION_LOCK_GID",
            unsafe { libc::getegid() }.to_string(),
        );
        command
    }

    fn exec(&self, program: &str, args: &[&str]) -> String {
        run(Command::new("ip")
            .args([
                "netns",
                "exec",
                &vnet_dataplane::router_namespace_name(&self.name),
                program,
            ])
            .args(args))
    }

    fn diagnostics(&self, interface: &str) -> String {
        let router = vnet_dataplane::router_namespace_name(&self.name);
        let output = |program: &str, args: &[&str]| {
            let result = Command::new(program).args(args).output().unwrap();
            format!(
                "$ {program} {}\nstatus: {}\n{}{}",
                args.join(" "),
                result.status,
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr),
            )
        };
        [
            output("ip", &["-n", &router, "-6", "addr", "show"]),
            output(
                "ip",
                &["-n", &router, "-6", "route", "show", "table", "all"],
            ),
            output("ip", &["-n", &router, "-6", "neigh", "show"]),
            output(
                "ip",
                &["-n", &router, "-s", "link", "show", "dev", interface],
            ),
            output(
                "ip",
                &[
                    "-n",
                    &self.workload_namespace(),
                    "-s",
                    "link",
                    "show",
                    "dev",
                    "eth0",
                ],
            ),
            output(
                "ip",
                &[
                    "netns",
                    "exec",
                    &router,
                    "sysctl",
                    "-n",
                    "net.ipv6.conf.all.forwarding",
                    "net.ipv6.conf.default.forwarding",
                    &format!("net.ipv6.conf.{interface}.forwarding"),
                ],
            ),
            output("ip", &["netns", "exec", &router, "wg", "show", interface]),
            output(
                "ip",
                &["netns", "exec", &router, "nft", "-a", "list", "ruleset"],
            ),
        ]
        .join("\n")
    }

    fn workload_namespace(&self) -> String {
        run(self
            .command()
            .args(["endpoint", "namespace", &self.name, "workload"]))
        .trim()
        .into()
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        let _ = self
            .command()
            .args(["network", "delete", &self.name])
            .output();
    }
}

fn private_key(encoded: &str) -> PrivateKey {
    PrivateKey::parse(encoded).unwrap()
}

fn issue_peer(
    store: &IdentityStore,
    network: &str,
    identity: &str,
    key: &PrivateKey,
    prefix: &str,
) {
    let prefix = prefix.parse().unwrap();
    let token = store
        .issue_enrollment(network, identity, &[prefix], 200)
        .unwrap();
    store
        .enroll(&token.secret, key.public_key().as_str(), 100)
        .unwrap();
}

fn overlay_command(
    db: &Path,
    network: &str,
    identity: &str,
    key_file: &Path,
    address: &str,
    port: u16,
    interface: Option<&str>,
) -> Command {
    static NEXT_HELPER: AtomicUsize = AtomicUsize::new(0);
    static HELPERS: OnceLock<Mutex<Vec<std::process::Child>>> = OnceLock::new();
    static REGISTER_CLEANUP: Once = Once::new();

    extern "C" fn stop_helpers() {
        if let Some(helpers) = HELPERS.get()
            && let Ok(mut helpers) = helpers.lock()
        {
            for helper in helpers.iter_mut() {
                let _ = helper.kill();
                let _ = helper.wait();
            }
        }
    }

    let sequence = NEXT_HELPER.fetch_add(1, Ordering::Relaxed);
    let directory = db.parent().expect("test database has parent");
    let identity_db = db.with_extension("identity.db");
    let profile = directory.join(format!("overlay-{sequence}.toml"));
    let socket_dir = directory.join(format!("helper-{sequence}"));
    fs::create_dir(&socket_dir).unwrap();
    fs::set_permissions(&socket_dir, Permissions::from_mode(0o750)).unwrap();
    let socket = socket_dir.join("helper.sock");
    fs::write(
        &profile,
        format!(
            "[[overlays]]\nnetwork = \"{network}\"\nidentity = \"{identity}\"\nprivate_key_file = \"{}\"\naddresses = [\"{address}\"]\nlisten_port = {port}\ninterface = \"{}\"\nmtu = 1500\n",
            key_file.display(),
            interface.unwrap_or("vnet-wg0")
        ),
    )
    .unwrap();
    fs::set_permissions(&profile, Permissions::from_mode(0o644)).unwrap();
    let helper = std::env::var_os("VNET_HELPER_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::current_exe().ok().and_then(|executable| {
                executable
                    .ancestors()
                    .find(|ancestor| ancestor.file_name().is_some_and(|name| name == "debug"))
                    .map(|debug| debug.join("vnet-helper"))
            })
        })
        .expect("could not locate the helper test binary");
    assert!(
        helper.is_file(),
        "missing helper test binary: {}",
        helper.display()
    );
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let mut child = Command::new(helper)
        .args([
            "--database",
            db.to_str().unwrap(),
            "--identity-database",
            identity_db.to_str().unwrap(),
            "--overlay-config",
            profile.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
            "--socket-gid",
        ])
        .arg(gid.to_string())
        .args(["--allow-uid"])
        .arg(uid.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("vnet-helper exited before creating its socket: {status}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(socket.exists(), "vnet-helper did not create its socket");
    REGISTER_CLEANUP.call_once(|| unsafe {
        libc::atexit(stop_helpers);
    });
    HELPERS
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap()
        .push(child);

    let mut command = Command::new(env!("CARGO_BIN_EXE_vnet"));
    command
        .arg("--db")
        .arg(db)
        .arg("--helper-socket")
        .arg(socket)
        .args(["overlay", "reconcile", "--network", network]);
    command
}

fn successful_output(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
#[ignore = "requires root, nftables, iproute2, ping, wireguard-tools, and kernel WireGuard support"]
fn ipv6_workload_traffic_uses_encrypted_overlay_and_denies_reverse_initiation() {
    assert_eq!(
        run(Command::new("id").arg("-u")).trim(),
        "0",
        "requires root"
    );
    let dir = TestDirectory::new();
    let suffix = std::process::id();
    let left_name = format!("v6-left-{suffix}");
    let right_name = format!("v6-right-{suffix}");
    let left_db = dir.0.join("left.db");
    let right_db = dir.0.join("right.db");
    let (left, left_address) = Network::new(&left_db, &left_name, "left");
    let (right, right_address) = Network::new(&right_db, &right_name, "right");
    let left_workload = left.workload_namespace();
    let right_workload = right.workload_namespace();

    let local_key = private_key(LOCAL_KEY);
    let remote_key = private_key(REMOTE_KEY);
    let left_key_file = dir.0.join("left.key");
    let right_key_file = dir.0.join("right.key");
    write_key(&left_key_file, LOCAL_KEY);
    write_key(&right_key_file, REMOTE_KEY);

    let sockets = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    let [left_endpoint, right_endpoint] = sockets
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let left_identity = IdentityStore::open(left_db.with_extension("identity.db")).unwrap();
    let right_identity = IdentityStore::open(right_db.with_extension("identity.db")).unwrap();
    for (store, network_name) in [(&left_identity, &left_name), (&right_identity, &right_name)] {
        issue_peer(store, network_name, "left", &local_key, "fd42:1:1::/64");
        issue_peer(store, network_name, "right", &remote_key, "fd42:1:2::/64");
        store.set_endpoint("left", left_endpoint).unwrap();
        store.set_endpoint("right", right_endpoint).unwrap();
    }
    drop(sockets);

    let suffix_interface = format!("v6wg{suffix}");
    let mut left_overlay = overlay_command(
        &left_db,
        &left_name,
        "left",
        &left_key_file,
        "192.0.2.9/32",
        left_endpoint.port(),
        None,
    );
    successful_output(&mut left_overlay);
    let mut right_overlay = overlay_command(
        &right_db,
        &right_name,
        "right",
        &right_key_file,
        "192.0.2.10/32",
        right_endpoint.port(),
        Some(&suffix_interface),
    );
    successful_output(&mut right_overlay);

    let route = left.exec("ip", &["-6", "route", "get", &right_address]);
    assert!(
        route.split_whitespace().any(|word| word == "dev") && route.contains("dev vnet-wg0"),
        "IPv6 route did not use WireGuard: {route}"
    );

    let ping = |namespace: &str, address: &str| {
        Command::new("ip")
            .args([
                "netns", "exec", namespace, "ping", "-6", "-c", "3", "-W", "2", address,
            ])
            .output()
            .unwrap()
    };
    let allowed = ping(&left_workload, &right_address);
    assert!(
        allowed.status.success(),
        "authorized IPv6 ping failed:\n{}\n{}\nLEFT ROUTER:\n{}\nRIGHT ROUTER:\n{}\nLEFT WORKLOAD ROUTES:\n{}\nRIGHT WORKLOAD ROUTES:\n{}",
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr),
        left.diagnostics("vnet-wg0"),
        right.diagnostics(&suffix_interface),
        run(Command::new("ip").args(["-n", &left_workload, "-6", "route", "show"])),
        run(Command::new("ip").args(["-n", &right_workload, "-6", "route", "show"])),
    );
    let near_mtu = Command::new("ip")
        .args([
            "netns",
            "exec",
            &left_workload,
            "ping",
            "-6",
            "-M",
            "do",
            "-c",
            "1",
            "-W",
            "2",
            "-s",
            "1452",
            &right_address,
        ])
        .output()
        .unwrap();
    assert!(
        near_mtu.status.success(),
        "1500-byte non-fragmenting IPv6 packet failed:\n{}\n{}\nLEFT ROUTER:\n{}\nRIGHT ROUTER:\n{}",
        String::from_utf8_lossy(&near_mtu.stdout),
        String::from_utf8_lossy(&near_mtu.stderr),
        left.diagnostics("vnet-wg0"),
        right.diagnostics(&suffix_interface),
    );
    let left_transfer = left.exec("wg", &["show", "vnet-wg0", "transfer"]);
    assert!(
        left_transfer.lines().any(|line| line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
            > 0),
        "WireGuard reported no encrypted transfer after the allowed IPv6 ping: {left_transfer}"
    );
    let denied = ping(&right_workload, &left_address);
    assert_eq!(
        denied.status.code(),
        Some(1),
        "the reverse IPv6 flow must be denied by the destination-side network policy; stdout={} stderr={}",
        String::from_utf8_lossy(&denied.stdout),
        String::from_utf8_lossy(&denied.stderr)
    );
}
