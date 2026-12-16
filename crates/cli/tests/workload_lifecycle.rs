#![cfg(target_os = "linux")]

use std::{
    fs, io,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use vnet_controller::Store;
use vnet_core::{DnsSpec, NetworkConfig, NetworkSpec, SubnetSpec};

struct Fixture {
    dir: PathBuf,
    network: String,
    store: Store,
    runner: Option<Child>,
}

impl Fixture {
    fn cli(&self) -> Command {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_vnet"));
        cli.arg("--db").arg(self.dir.join("state.db"));
        cli
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::write(self.dir.join("release"), "");
        let _ = fs::write(self.dir.join("exit"), "");
        if let Some(mut runner) = self.runner.take() {
            let _ = wait_child(&mut runner);
        }
        if let Ok(endpoints) = self.store.endpoints(Some(&self.network)) {
            let _ = vnet_dataplane::remove_network(&self.network, &endpoints);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn wait_child(child: &mut Child) -> io::Result<ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "workload test child did not exit",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "requires root, namespace tools, nftables and SO_PEERPIDFD"]
fn run_pins_namespace_preserves_replacement_and_agent_recovers_dns_owner() {
    let network = format!("run-race-{}", std::process::id());
    let dir = std::env::temp_dir().join(&network);
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let store = Store::open(dir.join("state.db")).unwrap();
    let mut f = Fixture {
        dir,
        store,
        network: network.clone(),
        runner: None,
    };
    let config = NetworkConfig {
        network: NetworkSpec {
            name: network.clone(),
            cidr: "10.217.0.0/16".parse().unwrap(),
            default_policy: "deny".into(),
            encryption: "wireguard".into(),
        },
        subnets: vec![SubnetSpec {
            name: "app".into(),
            cidr: "10.217.1.0/24".parse().unwrap(),
        }],
        policies: vec![],
        peering_policies: vec![],
        dns: Some(DnsSpec {
            enabled: true,
            domain: "test.internal".into(),
            forwarding: Vec::new(),
        }),
        gateway: None,
    };
    f.store.apply(&config).unwrap();
    // Stop the launcher just before ip enters the namespace, when a name-only
    // launch would still be vulnerable to delete/recreate.
    let shim = f.dir.join("ip");
    fs::write(
        &shim,
        r#"#!/bin/sh
if [ "$1 $2 $4" = "netns exec setpriv" ]; then
    touch "$VNET_TEST_DIR/waiting"
    while [ ! -f "$VNET_TEST_DIR/release" ]; do sleep 0.02; done
fi
exec "$VNET_REAL_IP" "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let original_path = std::env::var_os("PATH").unwrap();
    let ip = std::env::split_paths(&original_path)
        .map(|p| p.join("ip"))
        .find(|p| p.is_file())
        .unwrap();
    let path = std::env::join_paths(
        std::iter::once(f.dir.clone()).chain(std::env::split_paths(&original_path)),
    )
    .unwrap();
    f.runner = Some(f.cli().env("VNET_REAL_IP",ip).env("VNET_TEST_DIR",&f.dir).env("PATH",path)
        .args(["run","--network",&network,"--subnet","app","--name","service","--","/bin/sh","-c",
            r#"stat -Lc '%i' /proc/self/ns/net > "$1/entered.tmp" && mv "$1/entered.tmp" "$1/entered"
while [ ! -f "$1/exit" ]; do sleep 0.02; done
"#, "workload"]).arg(&f.dir).stdin(Stdio::null()).spawn().unwrap());
    wait_for(&f.dir.join("waiting"));
    let old = f.store.endpoints(Some(&network)).unwrap().remove(0);
    let ns = vnet_dataplane::endpoint_namespace(&old);
    let ns_mount = Path::new("/run/netns").join(&ns);
    let old_inode = fs::metadata(&ns_mount).unwrap().ino();
    let router = vnet_dataplane::router_namespace_name(&network);
    let writer = fs::File::open(Path::new("/run/vnet-writers").join(&router)).unwrap();
    // SAFETY: the owned file stays open for this nonblocking probe.
    assert_eq!(
        unsafe { libc::flock(writer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1
    );
    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
    drop(writer);
    let mut deletion = f
        .cli()
        .args(["endpoint", "delete", &network, "service"])
        .spawn()
        .unwrap();
    fs::write(f.dir.join("release"), "").unwrap();
    wait_for(&f.dir.join("entered"));
    assert_eq!(
        fs::read_to_string(f.dir.join("entered")).unwrap().trim(),
        old_inode.to_string()
    );
    assert!(wait_child(&mut deletion).unwrap().success());
    assert!(
        f.cli()
            .args(["endpoint", "create", &network, "app", "service"])
            .status()
            .unwrap()
            .success()
    );
    let replacement = f.store.endpoints(Some(&network)).unwrap().remove(0);
    assert_ne!(replacement.id, old.id);
    assert_ne!(fs::metadata(&ns_mount).unwrap().ino(), old_inode);

    // Let the agent cache this revision while the original CLI still owns DNS.
    let agent = vnet_agent::Agent::new(f.store.clone(), Duration::from_secs(1)).unwrap();
    agent.reconcile_once().unwrap();
    let before = f.store.get_network(&network).unwrap().0;
    let query = || {
        let result = Command::new("ip")
            .args([
                "netns",
                "exec",
                &ns,
                "getent",
                "ahostsv4",
                "service.test.internal",
            ])
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(
            String::from_utf8(result.stdout)
                .unwrap()
                .split_whitespace()
                .next(),
            Some("10.217.1.2")
        );
    };
    query();
    let socket = Path::new("/run/vnet-dns-control").join(format!("{router}.sock"));
    let original_socket = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(&socket)
        .unwrap();
    agent.reconcile_once().unwrap();
    assert_eq!(
        original_socket.metadata().unwrap().ino(),
        fs::metadata(&socket).unwrap().ino()
    );
    fs::write(f.dir.join("exit"), "").unwrap();
    assert!(wait_child(&mut f.runner.take().unwrap()).unwrap().success());
    assert_eq!(
        f.store.endpoints(Some(&network)).unwrap()[0].id,
        replacement.id
    );
    assert_eq!(f.store.get_network(&network).unwrap().0, before);

    agent.reconcile_once().unwrap();
    assert_ne!(
        original_socket.metadata().unwrap().ino(),
        fs::metadata(&socket).unwrap().ino()
    );
    query();
    assert_eq!(
        f.store
            .reconciliation_status(&network)
            .unwrap()
            .unwrap()
            .applied_revision,
        Some(before)
    );
}
