#![cfg(target_os = "linux")]

use std::{
    fs::{File, OpenOptions},
    io::Write,
    net::IpAddr,
    os::fd::AsRawFd,
    process::Command,
    time::{Duration, Instant},
};
use vnet_core::{Endpoint, EndpointAttachment, NetworkConfig, NetworkSpec, SubnetSpec};
use vnet_dataplane::NetworkWriter;
use vnet_dataplane::router_namespace_name;

fn ip(args: &[&str]) -> String {
    let output = Command::new("ip").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

// Exercise a fresh host namespace so its bridge traffic cannot be accepted
// or denied by unrelated host Docker/firewall rules. The parent reaps the
// namespace, including test links, if any assertion fails.
fn isolated(test: &str) -> bool {
    if std::env::var_os("VNET_VM_TAP_TEST_NETNS").is_some() {
        return true;
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipped privileged {test}: requires root");
        return false;
    }
    let result = Command::new("unshare")
        .args(["--net", "--mount", "--propagation", "private"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env("VNET_VM_TAP_TEST_NETNS", "1")
        .status()
        .unwrap();
    assert!(result.success(), "{test} in isolated network namespace");
    false
}

fn fixture(ipv6: bool) -> (NetworkConfig, Endpoint) {
    let name = format!("vmtap-{}-{}", unsafe { libc::gettid() }, u8::from(ipv6));
    let config = NetworkConfig {
        network: NetworkSpec {
            name: name.clone(),
            cidr: (if ipv6 {
                "fd42:211::/48"
            } else {
                "10.211.0.0/16"
            })
            .parse()
            .unwrap(),
            default_policy: "deny".into(),
            encryption: "wireguard".into(),
        },
        subnets: vec![SubnetSpec {
            name: "guest".into(),
            cidr: (if ipv6 {
                "fd42:211:0:1::/64"
            } else {
                "10.211.1.0/24"
            })
            .parse()
            .unwrap(),
        }],
        policies: vec![],
        peering_policies: vec![],
        dns: None,
        gateway: None,
    };
    let endpoint = Endpoint {
        id: "00000000000000000000000000000001".into(),
        name: "guest1".into(),
        network: name.clone(),
        subnet: "guest".into(),
        address: (if ipv6 {
            "fd42:211:0:1::2"
        } else {
            "10.211.1.2"
        })
        .parse()
        .unwrap(),
        attachment: EndpointAttachment::VmTap,
        mac: Some("52:54:00:01:02:03".into()),
        domain_uuid: Some("c3548c1a-4265-49b4-b53e-6dc1ed079109".into()),
    };
    (config, endpoint)
}

fn tap_queue(name: &str) -> File {
    let tap = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .unwrap();
    // Linux TUNSETIFF attaches a single queue to the existing persistent TAP.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as _;
    assert_eq!(
        unsafe { libc::ioctl(tap.as_raw_fd(), libc::TUNSETIFF, &mut req) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    tap
}

#[test]
fn vm_tap_isolated_path_and_restart() {
    if !isolated("vm_tap_isolated_path_and_restart") {
        return;
    }
    let (config, endpoint) = fixture(false);
    let writer = NetworkWriter::acquire(&config.network.name).unwrap();
    let endpoints = std::slice::from_ref(&endpoint);
    let expected_tap = writer.vm_tap_name(&endpoint).unwrap();
    assert!(writer.vm_tap_info(&config, &endpoint).is_err());
    let foreign = Endpoint {
        network: "another-network".into(),
        ..endpoint.clone()
    };
    assert!(writer.vm_tap_name(&foreign).is_err());
    writer.reconcile(&config, endpoints).unwrap();
    assert!(writer.endpoints_ready(endpoints).unwrap());
    assert!(writer.endpoint_addresses_ready(&config, endpoints).unwrap());
    assert!(writer.endpoint_routes_ready(endpoints).unwrap());
    let inventory: Vec<serde_json::Value> =
        serde_json::from_str(&ip(&["-j", "-d", "link", "show"])).unwrap();
    let tap = inventory
        .iter()
        .find(|l| {
            l["linkinfo"]["info_data"]["type"] == "tap"
                && l["ifalias"]
                    .as_str()
                    .is_some_and(|a| a.contains(&endpoint.id))
        })
        .unwrap();
    let tap_name = tap["ifname"].as_str().unwrap();
    assert_eq!(tap_name, expected_tap);
    let bridge = tap["master"].as_str().unwrap();
    assert!(tap_name.len() <= 15 && bridge.len() <= 15);
    assert_eq!(
        inventory.iter().filter(|l| l["master"] == bridge).count(),
        2
    );
    let busy = tap_queue(tap_name);
    assert!(writer.remove_endpoint(&endpoint).is_err());
    let other = Endpoint {
        id: "00000000000000000000000000000002".into(),
        name: "guest2".into(),
        address: "10.211.1.3".parse().unwrap(),
        mac: Some("52:54:00:01:02:04".into()),
        ..endpoint.clone()
    };
    let both = [endpoint.clone(), other.clone()];
    writer.reconcile(&config, &both).unwrap();
    assert!(writer.endpoints_ready(&both).unwrap());
    assert_eq!(
        writer.vm_tap_info(&config, &endpoint).unwrap().tap_name,
        tap_name
    );
    assert!(
        writer.remove_endpoint(&endpoint).is_err(),
        "the guest still holds its original queue"
    );
    assert!(
        writer
            .reconcile_with_removals(&config, std::slice::from_ref(&other), endpoints)
            .is_err()
    );
    assert!(writer.endpoints_ready(&both).unwrap());
    writer
        .vm_tap_info(&config, &other)
        .expect("busy detach disabled forwarding for the other VM");
    assert!(
        writer
            .remove_network(&[other.clone(), endpoint.clone()])
            .is_err()
    );
    assert!(writer.endpoints_ready(&both).unwrap());
    writer
        .vm_tap_info(&config, &other)
        .expect("busy network removal disabled forwarding");
    writer
        .reconcile_with_removals(&config, endpoints, std::slice::from_ref(&other))
        .unwrap();
    writer.vm_tap_info(&config, &endpoint).unwrap();
    drop(busy);
    writer.reconcile(&config, endpoints).unwrap();
    let info = writer.vm_tap_info(&config, &endpoint).unwrap();
    assert_eq!(info.tap_name, tap_name);
    assert_eq!(
        (info.address, info.prefix_length, info.gateway.to_string()),
        (endpoint.address, 24, "10.211.1.1".into())
    );
    ip(&[
        "netns",
        "exec",
        &router_namespace_name(&endpoint.network),
        "nft",
        "flush",
        "chain",
        "netdev",
        &format!("vnet_{tap_name}"),
        "ingress",
    ]);
    assert!(
        !writer.endpoints_ready(endpoints).unwrap(),
        "an empty Ethernet guard must trigger repair"
    );
    writer.reconcile(&config, endpoints).unwrap();
    for object in [tap_name, bridge] {
        let alias = inventory.iter().find(|l| l["ifname"] == object).unwrap()["ifalias"]
            .as_str()
            .unwrap();
        ip(&["link", "set", object, "alias", "foreign"]);
        assert!(writer.reconcile(&config, endpoints).is_err());
        assert!(writer.remove_endpoint(&endpoint).is_err());
        ip(&["link", "set", object, "alias", alias]);
    }
    let foreign = format!("f{}", std::process::id());
    ip(&["link", "add", &foreign, "type", "dummy"]);
    ip(&["link", "set", &foreign, "master", bridge]);
    assert!(writer.reconcile(&config, endpoints).is_err());
    assert!(writer.remove_endpoint(&endpoint).is_err());
    ip(&["link", "del", &foreign]);
    ip(&["tuntap", "del", "dev", tap_name, "mode", "tap"]);
    assert!(!writer.endpoints_ready(endpoints).unwrap());
    writer.reconcile(&config, endpoints).unwrap();
    assert!(writer.endpoints_ready(endpoints).unwrap());
    writer.remove_network(endpoints).unwrap();
    writer.remove_endpoint(&endpoint).unwrap();
    let remaining = ip(&["-j", "link", "show"]);
    assert!(!remaining.contains(tap_name) && !remaining.contains(bridge));
}

fn datagram(source: IpAddr, target: IpAddr) -> Vec<u8> {
    let udp = [0x80, 0, 0x80, 1, 0, 8, 0, 0];
    let mut packet = match (source, target) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut header = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
            header.extend(s.octets());
            header.extend(d.octets());
            let sum: u32 = header
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&word| u32::from(u16::from_be_bytes(word)))
                .sum();
            let sum = (sum & 0xffff) + (sum >> 16);
            header[10..12].copy_from_slice(&(!((sum + (sum >> 16)) as u16)).to_be_bytes());
            header
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut header = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
            header.extend(s.octets());
            header.extend(d.octets());
            header
        }
        _ => unreachable!(),
    };
    packet.extend(udp);
    packet
}

// Count only the probe datagrams which survived the router's raw-prerouting
// guard. The normal input/forward policy still decides their final verdict.
fn check_ingress(ipv6: bool) {
    let (config, ep) = fixture(ipv6);
    let writer = NetworkWriter::acquire(&ep.network).unwrap();
    let endpoints = std::slice::from_ref(&ep);
    writer.reconcile(&config, endpoints).unwrap();
    let info = writer.vm_tap_info(&config, &ep).unwrap();
    let router = router_namespace_name(&ep.network);
    let links: Vec<serde_json::Value> =
        serde_json::from_str(&ip(&["-j", "-n", &router, "link", "show"])).unwrap();
    let rif = links.iter().find(|l| l["ifname"] != "lo").unwrap();
    let dst: Vec<u8> = rif["address"]
        .as_str()
        .unwrap()
        .split(':')
        .map(|s| u8::from_str_radix(s, 16).unwrap())
        .collect();
    let nft = |args: &[&str]| {
        let mut cmd = vec!["netns", "exec", &router, "nft"];
        cmd.extend(args);
        ip(&cmd)
    };
    nft(&[
        "add",
        "chain",
        "inet",
        "vnet",
        "probe",
        "{ type filter hook prerouting priority -299; policy accept; }",
    ]);
    nft(&[
        "add", "rule", "inet", "vnet", "probe", "udp", "dport", "32769", "counter",
    ]);
    let valid_mac = [0x52, 0x54, 0, 1, 2, 3];
    let other_mac = [0x52, 0x54, 0, 1, 2, 4];
    let forged: IpAddr = if ipv6 {
        "fd42:211:0:1::3"
    } else {
        "10.211.1.3"
    }
    .parse()
    .unwrap();
    let (other_src, other_dst) = if ipv6 {
        ("10.211.1.2", "10.211.1.1")
    } else {
        ("fd42:211:0:1::2", "fd42:211:0:1::1")
    };
    let mut tap = tap_queue(&info.tap_name);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let links: Vec<serde_json::Value> =
            serde_json::from_str(&ip(&["-j", "-d", "link", "show", "dev", &info.tap_name]))
                .unwrap();
        if links[0]["linkinfo"]["info_slave_data"]["state"] == "forwarding" {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    for (mac, src, dest) in [
        (other_mac, ep.address, info.gateway),
        (valid_mac, forged, info.gateway),
        (
            valid_mac,
            other_src.parse().unwrap(),
            other_dst.parse().unwrap(),
        ),
        (valid_mac, ep.address, info.gateway),
    ] {
        let mut frame = dst.clone();
        frame.extend(mac);
        frame.extend(if src.is_ipv4() {
            [0x08, 0x00]
        } else {
            [0x86, 0xdd]
        });
        frame.extend(datagram(src, dest));
        tap.write_all(&frame).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let counters = loop {
        let counts = nft(&["list", "chain", "inet", "vnet", "probe"]);
        if !counts.contains("packets 0 ") || Instant::now() >= deadline {
            break counts;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(counters.contains("packets 1 "), "{counters}");
    let guards = nft(&["list", "chain", "inet", "vnet", "ingress"]);
    assert_eq!(guards.matches("counter packets 1 ").count(), 3, "{guards}");
    if let (IpAddr::V4(addr), IpAddr::V4(gw)) = (ep.address, info.gateway) {
        // The router may answer ARP only from the registered IP/MAC or a
        // duplicate-address probe for that guest IP. A forged ARP sender
        // must never reach the router's ARP input hook.
        nft(&["add", "table", "arp", "probe"]);
        nft(&[
            "add",
            "chain",
            "arp",
            "probe",
            "input",
            "{ type filter hook input priority 0; policy accept; }",
        ]);
        nft(&[
            "add",
            "rule",
            "arp",
            "probe",
            "input",
            "arp",
            "operation",
            "request",
            "counter",
        ]);
        for (ether, sender, src) in [
            (other_mac, valid_mac, addr),
            (valid_mac, other_mac, addr),
            (valid_mac, valid_mac, "10.211.1.99".parse().unwrap()),
            (valid_mac, valid_mac, addr),
        ] {
            let mut frame = vec![0xff; 6];
            frame.extend(ether);
            frame.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
            frame.extend(sender);
            frame.extend(src.octets());
            frame.extend([0; 6]);
            frame.extend(gw.octets());
            tap.write_all(&frame).unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
        let counters = nft(&["list", "chain", "arp", "probe", "input"]);
        assert!(counters.contains("packets 1 "), "{counters}");
    }
    drop(tap);
    writer.remove_network(endpoints).unwrap();
}

#[test]
fn vm_tap_ingress_accepts_only_allocated_sources() {
    if !isolated("vm_tap_ingress_accepts_only_allocated_sources") {
        return;
    }
    check_ingress(false);
    check_ingress(true);
}
