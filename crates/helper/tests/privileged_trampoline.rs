// Root-owned, standalone fixture. The same test image acts as parent and
// trampoline so the production executable-identity check is exercised.
#[cfg(target_os = "linux")]
#[path = "../src/deadline.rs"]
mod deadline;
#[cfg(target_os = "linux")]
#[path = "../src/peer.rs"]
#[allow(
    unused_imports,
    dead_code,
    reason = "unit tests in the shared module use the regular test harness"
)]
mod peer;
#[cfg(target_os = "linux")]
#[path = "../src/trampoline.rs"]
mod trampoline;

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use std::{
        fs::{self, File},
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixListener,
        },
        path::PathBuf,
        process::{Command, Stdio},
    };
    use vnet_helper_protocol::RunWorkload;
    use vnet_overlay::{Backend, InterfaceName, LinuxBackend, NamespaceName, OverlayContext};

    if trampoline::internal_mode() {
        return trampoline::enter();
    }
    let mut args = std::env::args_os().skip(1);
    let mode = args.next();
    vnet_dataplane::restrict_helper_utilities();
    if mode.as_deref() == Some(std::ffi::OsStr::new("--create-test-netns")) {
        let status = vnet_dataplane::network_command("/usr/sbin/ip")
            .args(["netns", "add"])
            .arg(args.next().unwrap())
            .status()?;
        assert!(status.success());
        return Ok(());
    }
    if mode.as_deref() != Some(std::ffi::OsStr::new("--privileged")) {
        return Ok(());
    }
    let runtime = fs::metadata(std::env::var_os("RUNTIME_DIRECTORY").unwrap())?;
    assert_eq!(
        (runtime.uid(), runtime.gid(), runtime.mode() & 0o7777),
        (0, unsafe { libc::getegid() }, 0o750)
    );
    // Both direct and ip-netns-exec overlay commands must reach the ip shim
    // with precisely the original networking capabilities.
    for ns in [None, Some(NamespaceName::new("capability-probe").unwrap())] {
        let context = OverlayContext::new(InterfaceName::new("probe").unwrap(), ns, 254);
        let mtu = LinuxBackend::new().underlay_mtu(&context, "192.0.2.1:80".parse().unwrap())?;
        assert_eq!(mtu, Some(1400));
    }
    let directory = PathBuf::from(args.next().unwrap());
    let namespace = File::open(args.next().unwrap())?;
    let socket = directory.join("peer.sock");
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666))?;
    let mut client = Command::new("/usr/bin/setpriv")
        .args([
            "--reuid=65534",
            "--regid=65534",
            "--groups=65532,65533",
            "/usr/bin/python3",
            "-c",
            "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(1)",
        ])
        .arg(&socket)
        .spawn()?;
    let (stream, _) = listener.accept()?;
    let peer = peer::PeerIdentity::capture(&stream, &[65534])?;
    let mut request = RunWorkload {
        network: "fixture".into(),
        subnet: "apps".into(),
        endpoint: "task".into(),
        argv: vec!["cat".into(), "/proc/self/status".into()],
        env: vec![("PATH".into(), "/usr/bin".into())],
        cwd: "/".into(),
        interactive: false,
    };
    let prepare = |namespace: &File, request: &RunWorkload| {
        trampoline::prepare(
            &peer,
            namespace,
            request,
            [Stdio::null(), Stdio::piped(), Stdio::piped()],
        )
    };
    let child = prepare(&namespace, &request)?.start()?;
    let output = child.wait_with_output()?;
    assert!(output.status.success(), "{:?}", output.stderr);
    let status = String::from_utf8(output.stdout).unwrap();
    for field in ["Uid:", "Gid:"] {
        assert!(status.lines().any(|line| {
            line.split_whitespace()
                .eq([field, "65534", "65534", "65534", "65534"])
        }));
    }
    assert!(
        status
            .lines()
            .any(|line| line.split_whitespace().eq(["Groups:", "65532", "65533"]))
    );
    for field in ["CapEff:", "CapPrm:", "CapInh:", "CapBnd:", "CapAmb:"] {
        assert!(
            status
                .lines()
                .any(|line| line.split_whitespace().eq([field, "0000000000000000"]))
        );
    }
    assert!(
        status
            .lines()
            .any(|line| line.split_whitespace().eq(["NoNewPrivs:", "1"]))
    );

    request.argv = vec![
        "/usr/bin/python3".into(),
        "-c".into(),
        r#"
import os
from pathlib import Path
path = Path('/proc/self/cgroup').read_text().split('0::', 1)[1].strip()
for directory in [Path('/sys/fs/cgroup') / path.lstrip('/'), Path('/sys/fs/cgroup')]:
    try:
        fd = os.open(directory / 'cgroup.procs', os.O_WRONLY)
    except PermissionError:
        continue
    os.close(fd)
    raise SystemExit('workload can open cgroup.procs for writing')
"#
        .into(),
    ];
    let output = prepare(&namespace, &request)?.start()?.wait_with_output()?;
    assert!(
        output.status.success(),
        "{:?}",
        String::from_utf8_lossy(&output.stderr)
    );

    request.argv = vec!["/bin/sleep".into(), "30".into()];
    let mut running = prepare(&namespace, &request)?.start()?;
    running.kill()?;
    assert!(!running.wait()?.success());

    // Linux ties PDEATHSIG to the spawning thread. The helper process and
    // authenticated peer stay alive while this deliberately short worker exits.
    let mut orphan = std::thread::scope(|scope| {
        scope
            .spawn(|| prepare(&namespace, &request)?.start())
            .join()
            .unwrap()
    })?;
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(orphan.wait()?.signal(), Some(libc::SIGKILL));

    let marker = directory.join("operator/workload-ran");
    request.argv = vec!["/usr/bin/touch".into(), marker.display().to_string()];
    let waiting = prepare(&namespace, &request)?;
    let pid = waiting.id();
    // Feed the actual verifier the host ns instead of the expected endpoint.
    // Withholding the ACK after this failure must reap the child without exec.
    assert!(trampoline::verify_child(pid, &File::open("/proc/self/ns/net")?, &peer).is_err());
    drop(waiting);
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
    assert!(prepare(&File::open("/dev/null")?, &request).is_err());
    assert!(!marker.exists());
    request.argv = vec!["/does-not-exist".into()];
    assert_eq!(
        prepare(&namespace, &request)?
            .start()
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENOENT)
    );
    let script = directory.join("bare-script");
    fs::write(&script, format!("touch {}\n", marker.display()))?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    request.argv = vec![script.display().to_string()];
    assert_eq!(
        prepare(&namespace, &request)?
            .start()
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENOEXEC)
    );
    assert!(!marker.exists());
    drop(stream);
    assert!(client.wait()?.success());
    println!(
        "allowlisted peer, pinned netns, credentials, five empty capability sets, and failed launches passed"
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {}
