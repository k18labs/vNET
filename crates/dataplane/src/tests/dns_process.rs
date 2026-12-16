use super::*;
use std::{
    io::{BufRead, BufReader, Read},
    net::Shutdown,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::Child,
    thread,
    time::Duration,
};
use vnet_dns::{DnsControlRequest, DnsControlResponse, DnsControlResult};

const CHILD: &str = "VNET_DNS_TEST_OWNER";
const TEST: &str = "linux::tests::dns_process::cross_process_dns_owner_lifecycle";

struct Environment {
    network: String,
    endpoints: Vec<Endpoint>,
    child: Option<Child>,
}

impl Drop for Environment {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = remove_network(&self.network, &self.endpoints);
    }
}

impl Environment {
    fn start_child(&mut self) {
        let child = Command::new(env::current_exe().unwrap())
            .args(["--ignored", "--exact", TEST, "--nocapture"])
            .env(CHILD, &self.network)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        self.child = Some(child);
        let stdout = self.child.as_mut().unwrap().stdout.as_mut().unwrap();
        assert!(
            BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
                .any(|line| line == "OWNER_READY")
        );
    }

    fn confirm_child_stopped(&mut self) {
        let child = self.child.as_mut().unwrap();
        child.stdin.take().unwrap().write_all(b"stopped\n").unwrap();
        assert!(child.wait().unwrap().success());
        self.child = None;
    }
}

fn assert_answer(endpoint: &Endpoint, name: &str, expected: &str) {
    // Query the router directly through each transport, including over IPv6.
    let probe = r#"
import ipaddress, socket, struct, sys
name, expected = sys.argv[1:]
target = ipaddress.ip_address(expected)
family = socket.AF_INET if target.version == 4 else socket.AF_INET6
kind = 1 if target.version == 4 else 28
resolver = next(line.split()[1] for line in open("/etc/resolv.conf") if line.startswith("nameserver "))
qname = b"".join(bytes([len(x)]) + x for x in name.encode().split(b".")) + b"\0"
query = struct.pack("!6H", 23, 0x100, 1, 0, 0, 0) + qname + struct.pack("!HH", kind, 1)
for transport in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    with socket.socket(family, transport) as sock:
        sock.settimeout(3)
        sock.connect((resolver, 53))
        if transport == socket.SOCK_STREAM:
            sock.sendall(struct.pack("!H", len(query)) + query)
            with sock.makefile("rb") as stream:
                response = stream.read(struct.unpack("!H", stream.read(2))[0])
        else:
            sock.send(query)
            response = sock.recv(4096)
        ident, flags, questions, answers = struct.unpack_from("!4H", response)
        assert (ident, flags & 15, questions, answers) == (23, 0, 1, 1)
        assert response.endswith(target.packed), (response, target)
"#;
    checked(
        "ip",
        &[
            "netns",
            "exec",
            &endpoint_name(endpoint),
            "python3",
            "-c",
            probe,
            name,
            expected,
        ],
    )
    .unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    Reject,
    LoseUpdateAck,
    TimedOutStop,
}

// Put a one-shot test proxy in front of the real owner. It either rejects the
// request, or relays it and deliberately withholds the successful acknowledgment.
fn inject_control_failure(
    path: &Path,
    config: &NetworkConfig,
    endpoints: &[Endpoint],
    failure: Failure,
) {
    let original = path.with_extension("original");
    fs::rename(path, &original).unwrap();
    let listener = UnixListener::bind(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    let proxy = thread::spawn({
        let original = original.clone();
        move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut owner = UnixStream::connect(original).unwrap();
            let mut greeting = [0; 17];
            owner.read_exact(&mut greeting).unwrap();
            client.write_all(&greeting).unwrap();
            let mut frame = Vec::new();
            client.read_to_end(&mut frame).unwrap();
            if failure == Failure::TimedOutStop {
                let req: DnsControlRequest = serde_json::from_slice(&frame[4..]).unwrap();
                assert!(matches!(req.operation, vnet_dns::DnsControlOperation::Stop));
                thread::sleep(Duration::from_secs(4));
            } else if failure == Failure::Reject {
                let req: DnsControlRequest = serde_json::from_slice(&frame[4..]).unwrap();
                let response = serde_json::to_vec(&DnsControlResponse {
                    version: req.version,
                    request_id: req.request_id,
                    network: req.network,
                    result: DnsControlResult::Rejected {
                        message: "injected rejection".into(),
                    },
                })
                .unwrap();
                client
                    .write_all(&(response.len() as u32).to_be_bytes())
                    .unwrap();
                client.write_all(&response).unwrap();
            } else {
                owner.write_all(&frame).unwrap();
                owner.shutdown(Shutdown::Write).unwrap();
                let mut ack = Vec::new();
                owner.read_to_end(&mut ack).unwrap();
                let ack: DnsControlResponse = serde_json::from_slice(&ack[4..]).unwrap();
                assert_eq!(ack.result, DnsControlResult::Applied);
                // The client closes after its three-second read deadline.
                thread::sleep(Duration::from_secs(4));
            }
        }
    });
    let outcome = if failure == Failure::TimedOutStop {
        remove_network(&config.network.name, endpoints)
    } else {
        reconcile(config, endpoints)
    };
    proxy.join().unwrap();
    fs::rename(&original, path).unwrap();
    let error = outcome.unwrap_err().to_string();
    assert!(
        error.contains(if failure == Failure::Reject {
            "injected rejection"
        } else {
            "timed out"
        }),
        "{error}"
    );
    assert_eq!(
        forwarding(Some(&router_namespace_name(&config.network.name))),
        "0\n0\n"
    );
}

#[test]
#[ignore = "requires root, SO_PEERPIDFD, iproute2 and nftables"]
fn cross_process_dns_owner_lifecycle() {
    let child_network = env::var(CHILD).ok();
    let network = child_network
        .clone()
        .unwrap_or_else(|| format!("dns-process-{}", std::process::id()));
    let (mut config, worker) = fixture(network.clone());
    config.dns = Some(vnet_core::DnsSpec {
        enabled: true,
        domain: "test.internal".into(),
        forwarding: Vec::new(),
    });
    if child_network.is_some() {
        reconcile(&config, std::slice::from_ref(&worker)).unwrap();
        reconcile(&config, std::slice::from_ref(&worker)).unwrap();
        assert!(dns_owner::owns(&network));
        println!("OWNER_READY");
        let mut confirmation = String::new();
        io::stdin().read_line(&mut confirmation).unwrap();
        assert_eq!(confirmation, "stopped\n");
        assert!(!dns_owner::owns(&network));
        return;
    }
    let service = Endpoint {
        id: "service-id".into(),
        name: "service".into(),
        address: "10.211.1.3".parse().unwrap(),
        ..worker.clone()
    };
    let mut env = Environment {
        network: network.clone(),
        endpoints: vec![worker.clone(), service],
        child: None,
    };
    let router = router_namespace_name(&network);
    let socket = Path::new("/run/vnet-dns-control").join(format!("{router}.sock"));
    env.start_child();
    let inode = fs::metadata(&socket).unwrap().ino();
    // A root-UID process in the endpoint namespace receives no control greeting.
    checked("ip", &["netns", "exec", &endpoint_name(&worker), "python3", "-c",
        "import socket, sys; s = socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect(sys.argv[1]); assert s.recv(16) == b''",
        socket.to_str().unwrap()]).unwrap();
    inject_control_failure(&socket, &config, &env.endpoints, Failure::Reject);
    let rejected = Command::new("ip")
        .args([
            "netns",
            "exec",
            &endpoint_name(&worker),
            "getent",
            "ahostsv4",
            "service.test.internal",
        ])
        .status()
        .unwrap();
    assert_eq!(rejected.code(), Some(2), "rejected record became visible");
    inject_control_failure(&socket, &config, &env.endpoints, Failure::LoseUpdateAck);
    assert_answer(&worker, "service.test.internal", "10.211.1.3");
    reconcile(&config, &env.endpoints).unwrap();
    assert_eq!(forwarding(Some(&router)), "1\n1\n");
    assert_answer(&worker, "service.test.internal", "10.211.1.3");
    assert!(!dns_owner::owns(&network));
    assert_eq!(fs::metadata(&socket).unwrap().ino(), inode);

    inject_control_failure(&socket, &config, &env.endpoints, Failure::TimedOutStop);
    assert!(socket.exists());
    remove_network(&network, &env.endpoints).unwrap();
    assert!(!ns_exists(&router));
    env.confirm_child_stopped();
    env.start_child();
    config.dns.as_mut().unwrap().enabled = false;
    reconcile(&config, &env.endpoints).unwrap();
    assert!(!resolver_path(&worker).exists());
    assert!(!socket.exists());
    env.confirm_child_stopped();
    reconcile(&config, &env.endpoints).unwrap();

    // Delete and recreate the namespace while the old listener is pinned by its thread.
    config.dns.as_mut().unwrap().enabled = true;
    env.start_child();
    checked("ip", &["netns", "del", &router]).unwrap();
    reconcile(&config, &env.endpoints).unwrap();
    env.confirm_child_stopped();
    assert!(dns_owner::owns(&network));
    assert_answer(&worker, "service.test.internal", "10.211.1.3");

    // Start with a remote IPv4 owner, then migrate the empty network to IPv6.
    // Confirm its stop before the parent serves AAAA via UDP and TCP.
    remove_network(&network, &env.endpoints).unwrap();
    env.start_child();
    reconcile(&config, &[]).unwrap();
    for endpoint in &env.endpoints {
        remove_endpoint(endpoint).unwrap();
    }
    let mut v6 = config.clone();
    v6.network.cidr = "fd00:211::/32".parse().unwrap();
    v6.subnets[0].cidr = "fd00:211:1::/64".parse().unwrap();
    reconcile(&v6, &[]).unwrap();
    env.confirm_child_stopped();
    let service6 = Endpoint {
        address: "fd00:211:1::3".parse().unwrap(),
        ..env.endpoints[1].clone()
    };
    reconcile(&v6, std::slice::from_ref(&service6)).unwrap();
    assert_answer(&service6, "service.test.internal", "fd00:211:1::3");

    // Keep the old inode pinned so the kernel cannot reuse it for the IPv4 owner.
    let ipv6_socket = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(&socket)
        .unwrap();
    // Switch back through the same-process owner path.
    remove_endpoint(&service6).unwrap();
    reconcile(&config, &[]).unwrap();
    assert_ne!(
        ipv6_socket.metadata().unwrap().ino(),
        fs::metadata(&socket).unwrap().ino()
    );
    reconcile(&config, &env.endpoints).unwrap();
    assert_answer(&worker, "service.test.internal", "10.211.1.3");
}
