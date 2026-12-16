use crate::{
    Backend, InterfaceName, LinuxBackend, NamespaceName, OverlayConfig, OverlayContext, PeerState,
    PrivateKey, PublicKey, SocketNamespace, reconcile,
};
use serde_json::Value;
use std::{
    fs,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

#[test]
#[ignore = "invoked in a disposable child by the privileged WireGuard connectivity test"]
fn interrupted_creator() {
    let Ok(ns) = std::env::var("VNET_TEST_WG_NAMESPACE") else {
        return;
    };
    let ctx = OverlayContext::new(
        InterfaceName::new("wg-left").unwrap(),
        Some(NamespaceName::new(ns).unwrap()),
        254,
    )
    .with_socket_namespace(SocketNamespace::Root);
    if let Ok(public_key) = std::env::var("VNET_TEST_DELAYED_PEER") {
        let allowed_prefix = if std::env::var("VNET_TEST_WG_FAMILY").as_deref() == Ok("6") {
            "fd42:254::2/128"
        } else {
            "10.254.0.2/32"
        };
        LinuxBackend::new()
            .upsert_peer(
                &ctx,
                &PeerState {
                    public_key: PublicKey::parse(&public_key).unwrap(),
                    endpoint: None,
                    allowed_prefixes: [allowed_prefix.parse().unwrap()].into(),
                    persistent_keepalive: None,
                },
            )
            .unwrap();
    } else {
        LinuxBackend::new()
            .configure_interface(&ctx, &PrivateKey::parse(super::KEY_A).unwrap(), None, 1380)
            .unwrap();
    }
    panic!("expected test checkpoint to kill creator");
}

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn creator(namespace: &str) -> Command {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "--exact",
            "tests::crash_recovery::interrupted_creator",
            "--ignored",
            "--nocapture",
        ])
        .env("VNET_TEST_WG_NAMESPACE", namespace);
    child
}

fn crash(namespace: &str, stage: &str) {
    let status = creator(namespace)
        .env("VNET_TEST_WG_CRASH", stage)
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(9), "creator missed {stage}");
}

fn wait_until(check: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !check() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

fn waiting_on_journal(thread: &Path, ino: u64) -> bool {
    let tid = Path::new("/proc").join(thread);
    wait_until(|| {
        let Ok(syscall) = fs::read_to_string(tid.join("syscall")) else {
            return false;
        };
        let mut args = syscall.split_whitespace().skip(1);
        let Some(fd) = args
            .next()
            .and_then(|a| a.strip_prefix("0x"))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        else {
            return false;
        };
        args.next() == Some("0x1")
            && fs::metadata(tid.join("fd").join(fd.to_string())).is_ok_and(|st| st.ino() == ino)
    })
}

fn journal_replacement(left: &OverlayConfig, journal: &Path) {
    let old = fs::File::open(journal).unwrap();
    old.lock().unwrap();
    let receipt: Value = serde_json::from_reader(&old).unwrap();
    std::thread::scope(|scope| {
        let (started, reader) = std::sync::mpsc::channel();
        let inspect = scope.spawn(move || {
            started
                .send(fs::read_link("/proc/thread-self").unwrap())
                .unwrap();
            LinuxBackend::new().member_present(&left.context)
        });
        let blocked = waiting_on_journal(&reader.recv().unwrap(), old.metadata().unwrap().ino());
        // Model a writer's atomic publication while a reader is queued on
        // the previous journal inode. The new receipt belongs to another ns.
        let mut replaced = receipt.clone();
        replaced["target"] = Value::String("0:0".into());
        let next = journal.with_extension("replacement");
        fs::write(&next, serde_json::to_vec(&replaced).unwrap()).unwrap();
        fs::rename(next, journal).unwrap();
        old.unlock().unwrap();
        assert!(!inspect.join().unwrap().unwrap());
        assert!(blocked);
    });
    fs::write(journal, serde_json::to_vec(&receipt).unwrap()).unwrap();
}

fn pause_utility_and_kill_parent(
    mut child: Command,
    utility: &str,
    prefix: &str,
) -> std::path::PathBuf {
    let tag = fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap();
    let dir = std::env::temp_dir().join(format!("vnet-wg-delay-{}", tag.trim()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let wrapper = dir.join(utility);
    let path = std::env::var_os("PATH").unwrap();
    let real_utility = std::env::split_paths(&path)
        .map(|p| p.join(utility))
        .find(|p| p.is_file())
        .unwrap();
    fs::write(
        &wrapper,
        r#"#!/bin/sh
set -eu
case "$*" in "$DELAY_PREFIX"*)
    touch "$DELAY_DIR/started"
    for i in $(seq 1 500); do
        [ -f "$DELAY_DIR/release" ] && break
        sleep 0.05
    done
    [ -f "$DELAY_DIR/release" ] || exit 1
    "$REAL_UTILITY" "$@"
    if [ -n "${VNET_TEST_DELAYED_PEER:-}" ]; then
        "$REAL_UTILITY" show wg-left peers | grep -Fxq "$VNET_TEST_DELAYED_PEER"
    fi
    touch "$DELAY_DIR/applied"
    exit 0
    ;;
esac
exec "$REAL_UTILITY" "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    let mut paths = vec![dir.clone()];
    paths.extend(std::env::split_paths(&path));
    let mut first = child
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env("DELAY_DIR", &dir)
        .env("DELAY_PREFIX", prefix)
        .env("REAL_UTILITY", real_utility)
        .spawn()
        .unwrap();
    assert!(wait_until(|| dir.join("started").exists()));
    first.kill().unwrap();
    assert_eq!(first.wait().unwrap().signal(), Some(9));

    dir
}

fn retry_while_utility_is_paused(desired: &OverlayConfig, journal: &Path, dir: &Path) {
    let original = fs::File::open(journal).unwrap();
    let ino = original.metadata().unwrap().ino();
    assert!(matches!(
        original.try_lock_shared(),
        Err(fs::TryLockError::WouldBlock)
    ));
    std::thread::scope(|scope| {
        let (started, reader) = std::sync::mpsc::channel();
        let retry = scope.spawn(move || {
            started
                .send(fs::read_link("/proc/thread-self").unwrap())
                .unwrap();
            reconcile(&mut LinuxBackend::new(), desired)
        });
        // The original owner PID of an inherited flock may have exited.
        // Observe the retry thread's blocking syscall on this exact inode.
        let blocked = waiting_on_journal(&reader.recv().unwrap(), ino);
        fs::write(dir.join("release"), []).unwrap();
        retry.join().unwrap().unwrap();
        assert!(blocked, "retry failed to wait for the outstanding utility");
    });
    assert!(
        dir.join("applied").is_file(),
        "delayed kernel update did not complete"
    );
    fs::remove_dir_all(dir).unwrap();
}

fn delayed_add(left: &OverlayConfig, journal: &Path) {
    LinuxBackend::new().retire_member(&left.context).unwrap();
    let dir = pause_utility_and_kill_parent(
        creator(left.context.namespace().unwrap()),
        "ip",
        "link add dev wg-left ",
    );
    let original = fs::File::open(journal).unwrap();
    let ino = original.metadata().unwrap().ino();
    let intent: Value = serde_json::from_reader(original).unwrap();
    retry_while_utility_is_paused(left, journal, &dir);
    assert_ne!(ino, fs::metadata(journal).unwrap().ino());
    let receipt: Value = serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
    assert_eq!(intent["alias"], receipt["alias"]);
    assert!(receipt["object"].is_u64());
    assert!(
        !Command::new("ip")
            .args(["link", "show", "dev", "wg-left"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

fn delayed_peer_withdrawal(left: &OverlayConfig, journal: &Path) {
    let ns = left.context.namespace().unwrap();
    let key = left.peers()[0].public_key();
    let source = left
        .local_addresses()
        .iter()
        .next()
        .unwrap()
        .addr()
        .to_string();
    let destination = left.peers()[0]
        .allowed_prefixes()
        .iter()
        .next()
        .unwrap()
        .addr()
        .to_string();
    let family = if source.contains(':') { "-6" } else { "-4" };
    let mut backend = LinuxBackend::new();
    backend.remove_peer(&left.context, key).unwrap();
    let mut old = creator(ns);
    old.env("VNET_TEST_DELAYED_PEER", key.as_str());
    let dir = pause_utility_and_kill_parent(old, "wg", "set wg-left peer ");
    let mut withdrawn = left.clone();
    withdrawn.peers.clear();
    retry_while_utility_is_paused(&withdrawn, journal, &dir);

    let state = backend.inspect(&left.context).unwrap();
    assert!(state.peers.is_empty());
    assert!(state.routes.is_empty());
    assert!(crate::is_applied(&mut backend, &withdrawn).unwrap());
    assert!(
        !Command::new("ip")
            .args([
                "netns",
                "exec",
                ns,
                "ping",
                family,
                "-c",
                "1",
                "-W",
                "1",
                "-I",
                &source,
                &destination
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
}

pub(super) fn exercise(left: &OverlayConfig, other_ns: &str, assert_traffic: impl Fn()) {
    let ns = left.context.namespace().unwrap();
    let path = format!("/run/vnet-overlay-owners/ns-{ns}.link-wg-left");
    let record = || -> Value { serde_json::from_slice(&fs::read(&path).unwrap()).unwrap() };
    let mut backend = LinuxBackend::new();
    for stage in [
        "before-create",
        "after-create",
        "after-alias",
        "after-move",
        "after-receipt",
    ] {
        backend.retire_member(&left.context).unwrap();
        assert!(!backend.member_present(&left.context).unwrap());
        assert!(!ip(&["-n", ns, "route", "show"]).contains("wg-left"));
        crash(ns, stage);
        let saved = record();
        assert!(!saved.to_string().contains(super::KEY_A));
        assert_eq!(saved.get("object").is_some(), stage == "after-receipt");
        if stage == "before-create" {
            // Retain a foreign link occupying the name even when no WG exists.
            ip(&[
                "link",
                "add",
                "dev",
                "wg-left",
                "address",
                "02:00:00:00:00:01",
                "type",
                "dummy",
            ]);
            let snapshot = ip(&["-j", "-d", "link", "show", "dev", "wg-left"]);
            let object = fs::metadata("/sys/class/net/wg-left").unwrap().ino();
            assert!(reconcile(&mut backend, left).is_err());
            assert_eq!(
                snapshot,
                ip(&["-j", "-d", "link", "show", "dev", "wg-left"])
            );
            assert_eq!(
                object,
                fs::metadata("/sys/class/net/wg-left").unwrap().ino(),
                "failed reconciliation replaced the foreign interface"
            );
            assert_eq!(record(), saved);
            ip(&["link", "del", "wg-left"]);
        } else if stage == "after-create" {
            let original = ip(&["-N", "-j", "-d", "link", "show", "wg-left"]);
            let original: Vec<Value> = serde_json::from_str(&original).unwrap();
            assert_eq!(original[0]["ifindex"], saved["index"]);
            assert!(original[0].get("ifalias").is_none());
            let group = saved["group"].as_i64().unwrap().to_string();
            ip(&["link", "set", "dev", "wg-left", "group", "0"]);
            assert!(reconcile(&mut backend, left).is_err());
            assert_eq!(record(), saved);
            ip(&["link", "set", "dev", "wg-left", "group", &group]);
            // Rebind the expected target name to another live namespace.
            let mount = format!("/run/netns/{ns}");
            assert!(
                Command::new("mount")
                    .args(["--bind", &format!("/run/netns/{other_ns}"), &mount])
                    .status()
                    .unwrap()
                    .success()
            );
            let replaced = reconcile(&mut backend, left);
            assert!(
                Command::new("umount")
                    .arg(&mount)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(replaced.is_err());
            let other_socket = left
                .context
                .clone()
                .with_socket_namespace(SocketNamespace::Named(
                    NamespaceName::new(other_ns).unwrap(),
                ));
            assert!(backend.inspect(&other_socket).is_err());
            assert_eq!(record(), saved);
        }
        if matches!(stage, "after-alias" | "after-move" | "after-receipt") {
            let namespace = if stage == "after-alias" {
                None
            } else {
                Some(ns)
            };
            let mut query: Vec<&str> = namespace.into_iter().flat_map(|n| ["-n", n]).collect();
            query.extend(["-j", "-d", "link", "show", "wg-left"]);
            let rows: Vec<Value> = serde_json::from_str(&ip(&query)).unwrap();
            assert_eq!(rows[0]["ifalias"], saved["alias"]);
            assert!(
                rows[0]["flags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|v| v != "UP")
            );
            if stage == "after-alias" {
                ip(&["-n", ns, "link", "add", "wg-left", "type", "wireguard"]);
                ip(&[
                    "-n",
                    ns,
                    "link",
                    "set",
                    "wg-left",
                    "alias",
                    saved["alias"].as_str().unwrap(),
                ]);
                assert!(reconcile(&mut backend, left).is_err());
                assert_eq!(
                    rows,
                    serde_json::from_str::<Vec<Value>>(&ip(&query)).unwrap()
                );
                assert_eq!(record(), saved);
                ip(&["-n", ns, "link", "del", "wg-left"]);
            }
        }
        if stage == "after-move" {
            let group = saved["group"].as_i64().unwrap().to_string();
            let alias = saved["alias"].as_str().unwrap();
            // Occupy the expected name with a different object that copies
            // both the visible alias and group. The requested index differs.
            ip(&["-n", ns, "link", "set", "wg-left", "name", "wg-original"]);
            ip(&[
                "-n",
                ns,
                "link",
                "add",
                "wg-left",
                "group",
                &group,
                "type",
                "wireguard",
            ]);
            ip(&["-n", ns, "link", "set", "wg-left", "alias", alias]);
            let reject_replacement = |backend: &mut LinuxBackend| {
                let show = || ip(&["-n", ns, "-N", "-j", "-d", "link", "show", "wg-left"]);
                let before = show();
                assert!(reconcile(backend, left).is_err());
                assert!(backend.retire_member(&left.context).is_err());
                assert_eq!(show(), before);
                assert_eq!(record(), saved);
            };
            reject_replacement(&mut backend);
            ip(&["-n", ns, "link", "del", "wg-left"]);
            ip(&["-n", ns, "link", "set", "wg-original", "name", "wg-left"]);
            ip(&["-n", ns, "link", "set", "wg-left", "group", "0"]);
            reject_replacement(&mut backend);
            ip(&["-n", ns, "link", "set", "wg-left", "group", &group]);
        }
        reconcile(&mut backend, left).unwrap();
        assert_eq!(
            saved["alias"] == record()["alias"],
            stage != "before-create"
        );
        assert_traffic();
    }
    delayed_add(left, Path::new(&path));
    journal_replacement(left, Path::new(&path));
    assert_traffic();
    delayed_peer_withdrawal(left, Path::new(&path));
    // A replacement can repeat the old alias but lacks its sysfs object identity.
    let original = record();
    let alias = original["alias"].as_str().unwrap();
    ip(&["-n", ns, "link", "del", "wg-left"]);
    ip(&["-n", ns, "link", "add", "wg-left", "type", "wireguard"]);
    ip(&["-n", ns, "link", "set", "wg-left", "alias", alias]);
    let replacement = ip(&["-n", ns, "-j", "-d", "link", "show", "wg-left"]);
    assert!(reconcile(&mut backend, left).is_err());
    assert!(backend.retire_member(&left.context).is_err());
    assert_eq!(
        replacement,
        ip(&["-n", ns, "-j", "-d", "link", "show", "wg-left"])
    );
}
