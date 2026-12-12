use super::*;
use std::{
    fs,
    net::IpAddr,
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::Duration,
};
use vnet_core::{IngressRuleSpec, Protocol};

struct Cleanup {
    network: String,
    provider: String,
    endpoints: Vec<Endpoint>,
    temp: std::path::PathBuf,
    complete: bool,
}

impl Cleanup {
    fn finish(&mut self) -> Result<(), String> {
        if self.complete {
            return Ok(());
        }
        let mut errors = Vec::new();
        if let Err(error) = super::super::super::remove_network(&self.network, &self.endpoints) {
            errors.push(format!("remove network {}: {error}", self.network));
        }
        if let Err(error) = super::super::super::checked("ip", &["netns", "del", &self.provider]) {
            errors.push(format!(
                "remove provider namespace {}: {error:?}",
                self.provider
            ));
        }
        if let Err(error) = fs::remove_dir_all(&self.temp) {
            errors.push(format!(
                "remove temp directory {}: {error}",
                self.temp.display()
            ));
        }
        if errors.is_empty() {
            self.complete = true;
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn wait(mut self) -> ExitStatus {
        self.0.take().unwrap().wait().unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn start_listener(
    endpoint: &Endpoint,
    protocol: Protocol,
    target_port: u16,
    ready: &Path,
    result: &Path,
) -> ChildGuard {
    let server = r#"import socket,sys
address,port,ready,result,transport=sys.argv[1:]
family=socket.AF_INET6 if ':' in address else socket.AF_INET
kind=socket.SOCK_STREAM if transport=='tcp' else socket.SOCK_DGRAM
s=socket.socket(family,kind)
if family==socket.AF_INET6:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind((address,int(port),0,0) if family==socket.AF_INET6 else (address,int(port)))
if transport=='tcp':s.listen(1)
s.settimeout(1.5)
open(ready,'w').write('ready')
try:
 if transport=='tcp':
  c,peer=s.accept();local=c.getsockname()[1];c.recv(64);c.sendall(b'vnet-ingress-ok');c.close()
 else:
  _,peer=s.recvfrom(64);local=s.getsockname()[1];s.sendto(b'vnet-ingress-ok',peer)
 open(result,'w').write(str(local)+' '+peer[0])
except TimeoutError:open(result,'w').write('blocked')
"#;
    let protocol = match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        _ => unreachable!(),
    };
    let namespace = super::super::super::endpoint_name(endpoint);
    let child = Command::new("ip")
        .args(["netns", "exec", &namespace, "python3", "-u", "-c", server])
        .arg(endpoint.address.to_string())
        .arg(target_port.to_string())
        .arg(ready)
        .arg(result)
        .arg(protocol)
        .spawn()
        .unwrap();
    let guard = ChildGuard(Some(child));
    for _ in 0..100 {
        if ready.exists() {
            return guard;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let status = guard.wait();
    panic!("endpoint listener failed to start: {status}");
}

fn request(
    provider: &str,
    protocol: Protocol,
    external_address: &str,
    external_port: u16,
) -> std::process::Output {
    let client = match protocol {
        Protocol::Tcp => {
            r#"import socket,sys
host,port=sys.argv[1:];family=socket.AF_INET6 if ':' in host else socket.AF_INET
s=socket.socket(family,socket.SOCK_STREAM);s.settimeout(0.8)
try:
 s.connect((host,int(port),0,0) if family==socket.AF_INET6 else (host,int(port)))
 s.sendall(b'hello');print(s.recv(64).decode())
except OSError as error:print(error,file=sys.stderr);sys.exit(2)
"#
        }
        Protocol::Udp => {
            r#"import socket,sys
host,port=sys.argv[1:];family=socket.AF_INET6 if ':' in host else socket.AF_INET
s=socket.socket(family,socket.SOCK_DGRAM);s.settimeout(0.8)
s.sendto(b'hello',(host,int(port),0,0) if family==socket.AF_INET6 else (host,int(port)))
try:print(s.recvfrom(64)[0].decode())
except OSError as error:print(error,file=sys.stderr);sys.exit(2)
"#
        }
        _ => unreachable!(),
    };
    Command::new("ip")
        .args(["netns", "exec", provider, "python3", "-c", client])
        .arg(external_address)
        .arg(external_port.to_string())
        .output()
        .unwrap()
}

fn run_family(ipv4: bool) {
    use super::super::super::{
        checked, endpoint_name, ensure_namespace, gateway_ready, reconcile, router_namespace_name,
    };
    use crate::NetworkWriter;

    let pid = std::process::id();
    let suffix = if ipv4 { "v4" } else { "v6" };
    let network = format!("ingress-{suffix}-{pid}");
    let provider = format!("ingress-provider-{suffix}-{pid}");
    let router = router_namespace_name(&network);
    let external = if ipv4 {
        "192.0.2.10"
    } else {
        "2001:db8:99::10"
    };
    let provider_address = if ipv4 { "192.0.2.1" } else { "2001:db8:99::1" };
    let uplink_cidr = if ipv4 {
        "192.0.2.10/24"
    } else {
        "2001:db8:99::10/64"
    };
    let provider_cidr = if ipv4 {
        "192.0.2.1/24"
    } else {
        "2001:db8:99::1/64"
    };
    let (mut config, mut endpoints) = if ipv4 { fixture() } else { ipv6_fixture() };
    config.network.name = network.clone();
    endpoints.truncate(1);
    endpoints[0].network = network.clone();
    let gateway = config.gateway.as_mut().unwrap();
    gateway.node_identity = Some("gateway-a".into());
    gateway.nat = false;
    gateway.egress.clear();
    gateway.ingress = vec![
        IngressRuleSpec {
            endpoint: endpoints[0].name.clone(),
            external_address: external.parse::<IpAddr>().unwrap(),
            protocol: Protocol::Tcp,
            external_port: 28080,
            target_port: 18080,
        },
        IngressRuleSpec {
            endpoint: endpoints[0].name.clone(),
            external_address: external.parse::<IpAddr>().unwrap(),
            protocol: Protocol::Udp,
            external_port: 28081,
            target_port: 18081,
        },
    ];
    let pair_a = format!("i{pid}a");
    let pair_b = format!("i{pid}b");
    let temp = std::env::temp_dir().join(format!("vnet-ingress-{suffix}-{pid}"));
    fs::create_dir_all(&temp).unwrap();
    let mut cleanup = Cleanup {
        network: network.clone(),
        provider: provider.clone(),
        endpoints: endpoints.clone(),
        temp: temp.clone(),
        complete: false,
    };

    let host_forwarding = checked(
        "sysctl",
        &["-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"],
    )
    .unwrap()
    .stdout;
    let host_firewall = checked("nft", &["-s", "list", "ruleset"]).unwrap().stdout;

    ensure_namespace(&router).unwrap();
    ensure_namespace(&provider).unwrap();
    checked(
        "ip",
        &[
            "link", "add", &pair_a, "type", "veth", "peer", "name", &pair_b,
        ],
    )
    .unwrap();
    checked("ip", &["link", "set", &pair_a, "netns", &router]).unwrap();
    checked("ip", &["link", "set", &pair_b, "netns", &provider]).unwrap();
    checked(
        "ip",
        &["-n", &router, "link", "set", &pair_a, "name", "uplink0"],
    )
    .unwrap();
    checked(
        "ip",
        &[
            "-n",
            &router,
            "link",
            "set",
            "dev",
            "uplink0",
            "alias",
            &format!("vnet-gateway:{network}"),
        ],
    )
    .unwrap();
    if ipv4 {
        checked(
            "ip",
            &["-n", &router, "addr", "add", uplink_cidr, "dev", "uplink0"],
        )
        .unwrap();
        checked(
            "ip",
            &[
                "-n",
                &provider,
                "addr",
                "add",
                provider_cidr,
                "dev",
                &pair_b,
            ],
        )
        .unwrap();
        checked("ip", &["-n", &router, "link", "set", "uplink0", "up"]).unwrap();
        checked("ip", &["-n", &provider, "link", "set", &pair_b, "up"]).unwrap();
        checked(
            "ip",
            &[
                "-n",
                &router,
                "route",
                "add",
                "default",
                "via",
                provider_address,
                "dev",
                "uplink0",
            ],
        )
        .unwrap();
    } else {
        checked(
            "ip",
            &[
                "-n",
                &router,
                "-6",
                "addr",
                "add",
                uplink_cidr,
                "dev",
                "uplink0",
                "nodad",
            ],
        )
        .unwrap();
        checked("ip", &["-n", &router, "link", "set", "uplink0", "up"]).unwrap();
        checked("ip", &["-n", &provider, "link", "set", &pair_b, "up"]).unwrap();
        checked(
            "ip",
            &[
                "-n",
                &provider,
                "-6",
                "addr",
                "add",
                provider_cidr,
                "dev",
                &pair_b,
                "nodad",
            ],
        )
        .unwrap();
        checked(
            "ip",
            &[
                "-n",
                &router,
                "-6",
                "route",
                "add",
                "default",
                "via",
                provider_address,
                "dev",
                "uplink0",
            ],
        )
        .unwrap();
    }
    reconcile(&config, &endpoints).unwrap();
    assert!(gateway_ready(&config, &endpoints).unwrap());

    let endpoint_ns = endpoint_name(&endpoints[0]);
    if !ipv4 {
        // Resolve the router's uplink neighbor before the first measured flow;
        // initial IPv6 Neighbor Discovery can consume a short TCP timeout.
        let _ = Command::new("ip")
            .args([
                "netns", "exec", &provider, "ping", "-6", "-c", "2", "-W", "1", external,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let family = if ipv4 { "-4" } else { "-6" };
    let route = checked(
        "ip",
        &["-j", family, "-n", &endpoint_ns, "route", "show", "default"],
    )
    .unwrap();
    let route: serde_json::Value = serde_json::from_slice(&route.stdout).unwrap();
    assert_eq!(
        route.as_array().unwrap().len(),
        1,
        "an exposed endpoint needs one family-specific return route"
    );
    let other_family = if ipv4 { "-6" } else { "-4" };
    let other_route = checked(
        "ip",
        &[
            "-j",
            other_family,
            "-n",
            &endpoint_ns,
            "route",
            "show",
            "default",
        ],
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&other_route.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        0
    );

    for (protocol, external_port, target_port) in
        [(Protocol::Tcp, 28080, 18080), (Protocol::Udp, 28081, 18081)]
    {
        let ready = temp.join(format!("ready-{external_port}"));
        let result = temp.join(format!("result-{external_port}"));
        let listener = start_listener(&endpoints[0], protocol, target_port, &ready, &result);
        let response = request(&provider, protocol, external, external_port);
        assert!(
            response.status.success(),
            "authorized request failed: {}",
            String::from_utf8_lossy(&response.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&response.stdout).trim(),
            "vnet-ingress-ok"
        );
        assert!(listener.wait().success());
        assert_eq!(
            fs::read_to_string(result).unwrap(),
            format!("{target_port} {provider_address}"),
            "DNAT must reach the target port and preserve the provider source"
        );
    }

    for (protocol, external_port, target_port) in
        [(Protocol::Tcp, 28082, 18080), (Protocol::Udp, 28083, 18081)]
    {
        let ready = temp.join(format!("blocked-ready-{external_port}"));
        let result = temp.join(format!("blocked-result-{external_port}"));
        let listener = start_listener(&endpoints[0], protocol, target_port, &ready, &result);
        assert!(
            !request(&provider, protocol, external, external_port)
                .status
                .success(),
            "unpublished port {external_port} unexpectedly connected"
        );
        assert!(listener.wait().success());
        assert_eq!(fs::read_to_string(result).unwrap(), "blocked");
    }

    checked(
        "ip",
        &[
            "netns",
            "exec",
            &router,
            "nft",
            "flush",
            "chain",
            "inet",
            "vnet",
            "prerouting",
        ],
    )
    .unwrap();
    assert!(!gateway_ready(&config, &endpoints).unwrap());
    reconcile(&config, &endpoints).unwrap();
    assert!(gateway_ready(&config, &endpoints).unwrap());

    for (protocol, external_port, target_port) in
        [(Protocol::Tcp, 28080, 18080), (Protocol::Udp, 28081, 18081)]
    {
        let ready = temp.join(format!("recovered-ready-{external_port}"));
        let result = temp.join(format!("recovered-result-{external_port}"));
        let listener = start_listener(&endpoints[0], protocol, target_port, &ready, &result);
        let response = request(&provider, protocol, external, external_port);
        assert!(
            response.status.success(),
            "recovered ingress request failed: {}",
            String::from_utf8_lossy(&response.stderr)
        );
        assert!(listener.wait().success());
        assert_eq!(
            fs::read_to_string(result).unwrap(),
            format!("{target_port} {provider_address}")
        );
    }

    config
        .gateway
        .as_mut()
        .unwrap()
        .ingress
        .retain(|rule| rule.protocol == Protocol::Udp);
    reconcile(&config, &endpoints).unwrap();
    assert!(gateway_ready(&config, &endpoints).unwrap());
    let ready = temp.join("removed-ready");
    let result = temp.join("removed-result");
    let listener = start_listener(&endpoints[0], Protocol::Tcp, 18080, &ready, &result);
    assert!(
        !request(&provider, Protocol::Tcp, external, 28080)
            .status
            .success()
    );
    assert!(listener.wait().success());
    assert_eq!(fs::read_to_string(result).unwrap(), "blocked");

    let writer = NetworkWriter::acquire(&network).unwrap();
    writer
        .reconcile_with_removals(&config, &[], &endpoints)
        .unwrap();
    assert!(
        !writer.gateway_ready(&config, &[]).unwrap(),
        "a missing ingress target should make gateway readiness false"
    );
    let prerouting = checked(
        "ip",
        &[
            "netns",
            "exec",
            &router,
            "nft",
            "list",
            "chain",
            "inet",
            "vnet",
            "prerouting",
        ],
    )
    .unwrap();
    assert!(
        !String::from_utf8_lossy(&prerouting.stdout).contains(" dnat "),
        "removing an endpoint must remove its stale DNAT rule"
    );
    let disabled = NetworkConfig {
        gateway: None,
        ..config
    };
    writer.reconcile_with_removals(&disabled, &[], &[]).unwrap();
    drop(writer);
    cleanup.finish().unwrap();
    let remaining_namespaces =
        String::from_utf8_lossy(&checked("ip", &["netns", "list"]).unwrap().stdout).to_string();
    for name in [&router, &provider, &endpoint_ns] {
        assert!(
            !remaining_namespaces
                .lines()
                .any(|line| line.split_whitespace().next() == Some(name.as_str())),
            "namespace {name} remained after cleanup"
        );
    }
    assert!(!temp.exists(), "temporary directory remained after cleanup");

    assert_eq!(
        checked(
            "sysctl",
            &["-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"],
        )
        .unwrap()
        .stdout,
        host_forwarding,
        "ingress changed host forwarding"
    );
    assert_eq!(
        checked("nft", &["-s", "list", "ruleset"]).unwrap().stdout,
        host_firewall,
        "ingress changed the host nftables ruleset"
    );
}

#[test]
#[ignore = "requires root, iproute2, nftables, and python3"]
fn provider_namespace_proves_ipv4_ingress_translation_cleanup_and_drift_repair() {
    run_family(true);
}

#[test]
#[ignore = "requires root, iproute2, nftables, and python3"]
fn provider_namespace_proves_ipv6_ingress_translation_cleanup_and_drift_repair() {
    run_family(false);
}
