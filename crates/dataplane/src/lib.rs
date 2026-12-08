//! Linux kernel networking backend for local v0.1 networks.
//!
//! Every network gets a private router namespace. Every endpoint gets a separate
//! namespace and a point-to-point veth into that router. Workload packets always
//! pass through the router firewall, including packets between endpoints in the
//! same subnet; the host's global forwarding settings are never changed.

#[cfg(target_os = "linux")]
use std::process::Command;
use thiserror::Error;
use vnet_core::{Endpoint, NetworkConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub component: &'static str,
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Error)]
pub enum DataplaneError {
    #[error("vNET's local dataplane is supported on Linux only")]
    Unsupported,
    #[error("required Linux command `{0}` was not found")]
    MissingCommand(String),
    #[error("network operation `{program} {arguments}` failed (exit {code:?}): {stderr}")]
    Command {
        program: String,
        arguments: String,
        code: Option<i32>,
        stderr: String,
    },
    #[error("invalid endpoint state: {0}")]
    InvalidEndpoint(String),
    #[error("network `{0}` has no free host address for its router")]
    NoGateway(String),
    #[error("network `{0}` has too many endpoints for the local point-to-point address pool")]
    AddressPoolExhausted(String),
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        env, fs,
        io::Write,
        net::IpAddr,
        process::{Output, Stdio},
        str::FromStr,
    };
    use vnet_core::{PolicyAction, Protocol, address_in_subnet};

    fn capability_mask(status: &str) -> Option<u64> {
        status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:\t"))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
    }

    fn has_capability(mask: Option<u64>, capability: u32) -> bool {
        mask.is_some_and(|mask| mask & (1u64 << capability) != 0)
    }

    fn command_path(name: &str) -> Option<String> {
        env::split_paths(&env::var_os("PATH")?).find_map(|directory| {
            let path = directory.join(name);
            path.is_file().then(|| path.display().to_string())
        })
    }

    pub fn doctor() -> Vec<Diagnostic> {
        let mut checks = Vec::new();
        for command in ["ip", "sysctl", "nft", "setpriv"] {
            match command_path(command) {
                Some(path) => checks.push(Diagnostic {
                    component: command,
                    available: true,
                    detail: path,
                }),
                None => checks.push(Diagnostic {
                    component: command,
                    available: false,
                    detail: "not found on PATH; install the required Linux networking tools".into(),
                }),
            }
        }
        let wireguard = command_path("wg");
        checks.push(Diagnostic {
            component: "wg",
            available: wireguard.is_some(),
            detail: wireguard.unwrap_or_else(|| {
                "not found; WireGuard remote overlays are not enabled in this build".into()
            }),
        });

        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let mask = capability_mask(&status);
        for (name, capability, purpose) in [
            ("CAP_NET_ADMIN", 12, "veth, routes, and firewall rules"),
            ("CAP_SYS_ADMIN", 21, "network namespace management"),
        ] {
            let available = has_capability(mask, capability);
            checks.push(Diagnostic {
                component: name,
                available,
                detail: if available {
                    format!("available for {purpose}")
                } else {
                    format!("missing; required for {purpose}")
                },
            });
        }
        checks.push(Diagnostic {
            component: "kernel",
            available: true,
            detail: fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_else(|_| "Linux kernel version unavailable".into())
                .trim()
                .to_owned(),
        });
        checks
    }

    fn hash(parts: &[&str]) -> u64 {
        let mut h = Sha256::new();
        for part in parts {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        u64::from_be_bytes(h.finalize()[..8].try_into().expect("fixed digest length"))
    }

    fn router_name(network: &str) -> String {
        format!("vnet-r-{:016x}", hash(&[network]))
    }

    fn endpoint_name(endpoint: &Endpoint) -> String {
        format!("vnet-e-{:016x}", hash(&[&endpoint.network, &endpoint.name]))
    }

    fn router_if(endpoint: &Endpoint) -> String {
        format!(
            "r{:012x}",
            hash(&[&endpoint.network, &endpoint.name]) & 0x0000_ffff_ffff_ffff
        )
    }

    fn host_if(endpoint: &Endpoint) -> String {
        format!(
            "h{:012x}",
            hash(&[&endpoint.network, &endpoint.name]) & 0x0000_ffff_ffff_ffff
        )
    }

    fn peer_if(endpoint: &Endpoint) -> String {
        format!(
            "p{:012x}",
            hash(&[&endpoint.network, &endpoint.name]) & 0x0000_ffff_ffff_ffff
        )
    }

    fn checked(program: &str, args: &[&str]) -> Result<Output, DataplaneError> {
        let output = Command::new(program).args(args).output().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DataplaneError::MissingCommand(program.into())
            } else {
                DataplaneError::Command {
                    program: program.into(),
                    arguments: args.join(" "),
                    code: None,
                    stderr: e.to_string(),
                }
            }
        })?;
        if !output.status.success() {
            return Err(DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().into(),
            });
        }
        Ok(output)
    }

    fn checked_stdin(program: &str, args: &[&str], input: &str) -> Result<Output, DataplaneError> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    DataplaneError::MissingCommand(program.into())
                } else {
                    DataplaneError::Command {
                        program: program.into(),
                        arguments: args.join(" "),
                        code: None,
                        stderr: e.to_string(),
                    }
                }
            })?;
        child
            .stdin
            .as_mut()
            .expect("stdin was piped")
            .write_all(input.as_bytes())
            .map_err(|e| DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: None,
                stderr: e.to_string(),
            })?;
        let output = child
            .wait_with_output()
            .map_err(|e| DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: None,
                stderr: e.to_string(),
            })?;
        if !output.status.success() {
            return Err(DataplaneError::Command {
                program: program.into(),
                arguments: args.join(" "),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().into(),
            });
        }
        Ok(output)
    }

    fn ns_exists(name: &str) -> bool {
        Command::new("ip")
            .args(["netns", "list"])
            .output()
            .ok()
            .is_some_and(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some(name))
            })
    }

    fn link_exists(namespace: Option<&str>, name: &str) -> bool {
        let output = match namespace {
            Some(ns) => Command::new("ip")
                .args(["-n", ns, "link", "show", "dev", name])
                .output(),
            None => Command::new("ip")
                .args(["link", "show", "dev", name])
                .output(),
        };
        output.is_ok_and(|o| o.status.success())
    }

    fn remove_link(namespace: Option<&str>, name: &str) -> Result<(), DataplaneError> {
        if !link_exists(namespace, name) {
            return Ok(());
        }
        let result = match namespace {
            Some(ns) => checked("ip", &["-n", ns, "link", "del", "dev", name]),
            None => checked("ip", &["link", "del", "dev", name]),
        };
        if let Err(error) = result
            && link_exists(namespace, name)
        {
            return Err(error);
        }
        Ok(())
    }

    fn ensure_namespace(name: &str) -> Result<(), DataplaneError> {
        if !ns_exists(name) {
            checked("ip", &["netns", "add", name])?;
        }
        checked("ip", &["-n", name, "link", "set", "lo", "up"])?;
        Ok(())
    }

    fn transit_pair(endpoint: &Endpoint) -> Result<(IpAddr, IpAddr, u8), DataplaneError> {
        let slot = hash(&[&endpoint.id]);
        match endpoint.address {
            IpAddr::V4(_) => {
                // 169.254.0.0/16 is isolated inside each router namespace. Use
                // one stable /31 per endpoint so deleting peers never renumbers.
                let base = u32::from(std::net::Ipv4Addr::new(169, 254, 0, 0));
                let offset = ((slot % 32768) * 2) as u32;
                let router = IpAddr::V4((base + offset + 1).into());
                let peer = IpAddr::V4((base + offset).into());
                Ok((router, peer, 31))
            }
            IpAddr::V6(_) => {
                // Unique locally-scoped /127 links for IPv6-only networks.
                let base = u128::from(
                    std::net::Ipv6Addr::from_str("fd42:6b18:0:ffff::")
                        .expect("constant IPv6 address"),
                );
                let offset = u128::from(slot) * 2;
                let router = IpAddr::V6((base + offset).into());
                let peer = IpAddr::V6((base + offset + 1).into());
                Ok((router, peer, 127))
            }
        }
    }

    fn address_cidr(address: IpAddr, prefix: u8) -> String {
        format!("{address}/{prefix}")
    }

    fn replace_address(
        namespace: &str,
        address: IpAddr,
        prefix: u8,
        dev: &str,
    ) -> Result<(), DataplaneError> {
        let cidr = address_cidr(address, prefix);
        let mut args = vec!["-n", namespace, "addr", "replace", &cidr, "dev", dev];
        // The point-to-point addresses are allocated deterministically; disabling
        // DAD lets routes be installed during the same reconciliation pass.
        if address.is_ipv6() {
            args.push("nodad");
        }
        checked("ip", &args)?;
        Ok(())
    }

    fn ensure_link(
        endpoint: &Endpoint,
        router: &str,
        subnet: ipnet::IpNet,
        network: ipnet::IpNet,
    ) -> Result<(), DataplaneError> {
        let host = host_if(endpoint);
        let peer = peer_if(endpoint);
        let rif = router_if(endpoint);
        let ens = endpoint_name(endpoint);
        let router_link = link_exists(Some(router), &rif);
        let endpoint_link = link_exists(Some(&ens), "eth0");
        let host_link = link_exists(None, &host);
        if router_link != endpoint_link || host_link {
            // A process may stop between veth creation and moving both ends to
            // their namespaces. Discard the partial pair so a later revision
            // can recreate it from the persisted desired state.
            remove_link(Some(&ens), "eth0")?;
            remove_link(Some(router), &rif)?;
            remove_link(None, &host)?;
        }
        if !link_exists(Some(router), &rif) && !link_exists(Some(&ens), "eth0") {
            checked(
                "ip",
                &["link", "add", &host, "type", "veth", "peer", "name", &peer],
            )?;
            checked("ip", &["link", "set", &host, "netns", router])?;
            checked("ip", &["link", "set", &peer, "netns", &ens])?;
            checked("ip", &["-n", router, "link", "set", &host, "name", &rif])?;
            checked("ip", &["-n", &ens, "link", "set", &peer, "name", "eth0"])?;
        }
        if !link_exists(Some(router), &rif) || !link_exists(Some(&ens), "eth0") {
            return Err(DataplaneError::InvalidEndpoint(format!(
                "partial or inconsistent veth for {}",
                endpoint.name
            )));
        }
        let (router_transit, endpoint_transit, transit_prefix) = transit_pair(endpoint)?;
        let endpoint_prefix = if endpoint.address.is_ipv4() { 32 } else { 128 };
        address_in_subnet(endpoint.address, subnet)
            .map_err(|e| DataplaneError::InvalidEndpoint(e.to_string()))?;

        checked("ip", &["-n", router, "link", "set", &rif, "up"])?;
        replace_address(router, router_transit, transit_prefix, &rif)?;
        checked(
            "ip",
            &[
                "-n",
                router,
                "route",
                "replace",
                &address_cidr(endpoint.address, endpoint_prefix),
                "dev",
                &rif,
            ],
        )?;
        checked("ip", &["-n", &ens, "link", "set", "eth0", "up"])?;
        replace_address(&ens, endpoint_transit, transit_prefix, "eth0")?;
        replace_address(&ens, endpoint.address, endpoint_prefix, "eth0")?;
        checked(
            "ip",
            &[
                "-n",
                &ens,
                "route",
                "replace",
                &network.to_string(),
                "via",
                &router_transit.to_string(),
                "dev",
                "eth0",
                "src",
                &endpoint.address.to_string(),
            ],
        )?;
        Ok(())
    }

    fn nft_quote(value: &str) -> String {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn append_policy_rules(
        rules: &mut Vec<String>,
        config: &NetworkConfig,
        action: &PolicyAction,
        state: &str,
    ) {
        for policy in config
            .policies
            .iter()
            .filter(|p| std::mem::discriminant(&p.action) == std::mem::discriminant(action))
        {
            let Some(source) = config.subnets.iter().find(|s| s.name == policy.source) else {
                continue;
            };
            let Some(destination) = config.subnets.iter().find(|s| s.name == policy.destination)
            else {
                continue;
            };
            let source_v4 = matches!(source.cidr, ipnet::IpNet::V4(_));
            let destination_v4 = matches!(destination.cidr, ipnet::IpNet::V4(_));
            if source_v4 != destination_v4 {
                continue;
            }
            let fam = if source_v4 { "ip" } else { "ip6" };
            let base = format!(
                "{fam} saddr {} {fam} daddr {}",
                source.cidr, destination.cidr
            );
            let (proto_match, proto_ct) = match policy.protocol {
                Protocol::Tcp => (Some("tcp"), Some("tcp")),
                Protocol::Udp => (Some("udp"), Some("udp")),
                Protocol::Icmp if source_v4 => (Some("ip protocol icmp"), Some("icmp")),
                Protocol::Icmp => (Some("meta l4proto ipv6-icmp"), Some("ipv6-icmp")),
                Protocol::Any => (None, None),
            };
            let mut selector = base;
            if let Some(proto_match) = proto_match {
                selector.push_str(&format!(" {proto_match}"));
            }
            if !policy.ports.is_empty() {
                selector.push_str(&format!(
                    " dport {{ {} }}",
                    policy
                        .ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if state == "new" {
                selector = format!("ct state new {selector}");
            }
            rules.push(format!(
                "add rule inet vnet forward {selector} {} comment {}",
                if matches!(action, PolicyAction::Deny) {
                    "drop"
                } else {
                    "accept"
                },
                nft_quote(&format!("policy:{}", policy.name))
            ));
            if matches!(action, PolicyAction::Allow) {
                let mut established = format!(
                    "ct state established ct direction original ct original {fam} saddr {} ct original {fam} daddr {}",
                    source.cidr, destination.cidr
                );
                if let Some(proto_ct) = proto_ct {
                    established.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if !policy.ports.is_empty() {
                    established.push_str(&format!(
                        " ct original proto-dst {{ {} }}",
                        policy
                            .ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                rules.push(format!(
                    "add rule inet vnet forward {established} accept comment {}",
                    nft_quote(&format!("policy:{}:established", policy.name))
                ));
                let mut response = format!(
                    "ct state established ct direction reply ct original {fam} saddr {} ct original {fam} daddr {}",
                    source.cidr, destination.cidr
                );
                if let Some(proto_ct) = proto_ct {
                    response.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if !policy.ports.is_empty() {
                    response.push_str(&format!(
                        " ct original proto-dst {{ {} }}",
                        policy
                            .ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                rules.push(format!(
                    "add rule inet vnet forward {response} accept comment {}",
                    nft_quote(&format!("policy:{}:reply", policy.name))
                ));
                let mut related = format!(
                    "ct state related ct direction reply ct original {fam} saddr {} ct original {fam} daddr {}",
                    source.cidr, destination.cidr
                );
                if let Some(proto_ct) = proto_ct {
                    related.push_str(&format!(" ct original protocol {proto_ct}"));
                }
                if !policy.ports.is_empty() {
                    related.push_str(&format!(
                        " ct original proto-dst {{ {} }}",
                        policy
                            .ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                rules.push(format!(
                    "add rule inet vnet forward {related} accept comment {}",
                    nft_quote(&format!("policy:{}:related", policy.name))
                ));
            }
        }
    }

    fn firewall(
        config: &NetworkConfig,
        endpoints: &[Endpoint],
        router: &str,
    ) -> Result<(), DataplaneError> {
        let table_exists = Command::new("ip")
            .args([
                "netns", "exec", router, "nft", "list", "table", "inet", "vnet",
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        let mut script = String::new();
        if !table_exists {
            script.push_str("add table inet vnet\n");
            script.push_str("add chain inet vnet ingress { type filter hook prerouting priority raw; policy accept; }\n");
            script.push_str("add chain inet vnet forward { type filter hook forward priority filter; policy drop; }\n");
            script.push_str("add chain inet vnet input { type filter hook input priority filter; policy drop; }\n");
        } else {
            script.push_str("flush chain inet vnet ingress\nflush chain inet vnet forward\nflush chain inet vnet input\n");
        }
        script.push_str("add rule inet vnet input icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept comment \"vnet IPv6 neighbor discovery\"\n");
        for endpoint in endpoints {
            let rif = nft_quote(&router_if(endpoint));
            if endpoint.address.is_ipv4() {
                script.push_str(&format!("add rule inet vnet ingress iifname {rif} ip saddr != {} drop comment \"vnet anti-spoof\"\n", endpoint.address));
            } else {
                let (_, transit, _) = transit_pair(endpoint)?;
                script.push_str(&format!("add rule inet vnet ingress iifname {rif} ip6 saddr != {} ip6 saddr != {transit} ip6 saddr != fe80::/10 ip6 saddr != :: drop comment \"vnet anti-spoof\"\n", endpoint.address));
            }
        }
        // Explicit denies are evaluated before all allows. The chain's drop policy
        // denies unmatched traffic. Replies match the original authorized tuple,
        // so deleting an allow rule also blocks replies on existing flows.
        let mut policy_rules = Vec::new();
        append_policy_rules(&mut policy_rules, config, &PolicyAction::Deny, "");
        append_policy_rules(&mut policy_rules, config, &PolicyAction::Allow, "new");
        for rule in policy_rules {
            script.push_str(&rule);
            script.push('\n');
        }
        checked_stdin("ip", &["netns", "exec", router, "nft", "-f", "-"], &script)?;
        Ok(())
    }

    pub fn reconcile(config: &NetworkConfig, endpoints: &[Endpoint]) -> Result<(), DataplaneError> {
        vnet_core::validate_config(config)
            .map_err(|e| DataplaneError::InvalidEndpoint(e.to_string()))?;
        let router = router_name(&config.network.name);
        ensure_namespace(&router)?;
        checked(
            "ip",
            &[
                "netns",
                "exec",
                &router,
                "sysctl",
                "-q",
                "-w",
                "net.ipv4.ip_forward=1",
            ],
        )?;
        checked(
            "ip",
            &[
                "netns",
                "exec",
                &router,
                "sysctl",
                "-q",
                "-w",
                "net.ipv6.conf.all.forwarding=1",
            ],
        )?;
        let mut transit_addresses = std::collections::HashSet::new();
        for endpoint in endpoints {
            if endpoint.network != config.network.name {
                return Err(DataplaneError::InvalidEndpoint(format!(
                    "{} belongs to network {}, not {}",
                    endpoint.name, endpoint.network, config.network.name
                )));
            }
            let subnet = config
                .subnets
                .iter()
                .find(|s| s.name == endpoint.subnet)
                .ok_or_else(|| {
                    DataplaneError::InvalidEndpoint(format!("unknown subnet {}", endpoint.subnet))
                })?;
            let (router_transit, _, _) = transit_pair(endpoint)?;
            if !transit_addresses.insert(router_transit) {
                return Err(DataplaneError::AddressPoolExhausted(
                    config.network.name.clone(),
                ));
            }
            let ens = endpoint_name(endpoint);
            ensure_namespace(&ens)?;
            ensure_link(endpoint, &router, subnet.cidr, config.network.cidr)?;
        }
        firewall(config, endpoints, &router)
    }

    pub fn remove_endpoint(endpoint: &Endpoint) -> Result<(), DataplaneError> {
        let ns = endpoint_name(endpoint);
        if ns_exists(&ns) {
            checked("ip", &["netns", "del", &ns])?;
        }
        let router = router_name(&endpoint.network);
        let rif = router_if(endpoint);
        if ns_exists(&router) {
            remove_link(Some(&router), &rif)?;
        }
        Ok(())
    }

    pub fn remove_network(network: &str, endpoints: &[Endpoint]) -> Result<(), DataplaneError> {
        for endpoint in endpoints {
            remove_endpoint(endpoint)?;
        }
        let router = router_name(network);
        if ns_exists(&router) {
            checked("ip", &["netns", "del", &router])?;
        }
        Ok(())
    }

    pub fn endpoint_namespace(endpoint: &Endpoint) -> String {
        endpoint_name(endpoint)
    }

    pub fn run_in_endpoint(endpoint: &Endpoint, command: &[String]) -> Result<i32, DataplaneError> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
        use signal_hook::iterator::Signals;
        use std::{
            io::IsTerminal,
            os::unix::process::{CommandExt, ExitStatusExt},
        };

        if command.is_empty() {
            return Err(DataplaneError::InvalidEndpoint(
                "missing workload command".into(),
            ));
        }
        let ns = endpoint_name(endpoint);
        let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP, SIGQUIT]).map_err(|e| {
            DataplaneError::Command {
                program: "signal handler".into(),
                arguments: "register workload shutdown signals".into(),
                code: None,
                stderr: e.to_string(),
            }
        })?;
        let signal_handle = signals.handle();
        let mut process = Command::new("ip");
        process.args([
            "netns",
            "exec",
            &ns,
            "setpriv",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
        ]);
        process.args(command);
        // Keep interactive workloads in the caller's foreground group so they
        // retain normal terminal behavior. Noninteractive workloads get their
        // own process group so shutdown signals also reach child processes.
        if !std::io::stdin().is_terminal() {
            process.process_group(0);
        }
        let mut child = process.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DataplaneError::MissingCommand("ip or setpriv".into())
            } else {
                DataplaneError::Command {
                    program: "ip netns exec".into(),
                    arguments: command.join(" "),
                    code: None,
                    stderr: e.to_string(),
                }
            }
        })?;
        let child_pid = child.id() as libc::pid_t;
        let group_signals = !std::io::stdin().is_terminal();
        let signal_thread = std::thread::spawn(move || {
            for signal in signals.forever() {
                let target = if group_signals { -child_pid } else { child_pid };
                // SAFETY: the PID is the child process created immediately above;
                // a failed kill simply means it exited before the signal arrived.
                unsafe {
                    libc::kill(target, signal);
                }
            }
        });
        let status = child.wait().map_err(|e| DataplaneError::Command {
            program: "ip netns exec".into(),
            arguments: command.join(" "),
            code: None,
            stderr: e.to_string(),
        })?;
        signal_handle.close();
        let _ = signal_thread.join();
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ipnet::IpNet;
        use std::{net::IpAddr, str::FromStr};
        use vnet_core::{NetworkSpec, SubnetSpec};

        #[test]
        #[ignore = "requires root, iproute2, and nftables"]
        fn linux_backend_repairs_a_partial_endpoint_link_after_restart() {
            let network = format!("recovery-{}", std::process::id());
            let config = NetworkConfig {
                network: NetworkSpec {
                    name: network.clone(),
                    cidr: IpNet::from_str("10.211.0.0/16").unwrap(),
                    default_policy: "deny".into(),
                    encryption: "wireguard".into(),
                },
                subnets: vec![SubnetSpec {
                    name: "workload".into(),
                    cidr: IpNet::from_str("10.211.1.0/24").unwrap(),
                }],
                policies: vec![],
                dns: None,
                gateway: None,
            };
            let endpoint = Endpoint {
                id: "recovery-endpoint".into(),
                network: network.clone(),
                subnet: "workload".into(),
                name: "worker".into(),
                address: IpAddr::from_str("10.211.1.2").unwrap(),
            };
            let router = router_name(&network);
            let rif = router_if(&endpoint);
            let ens = endpoint_name(&endpoint);

            reconcile(&config, std::slice::from_ref(&endpoint)).unwrap();
            checked("ip", &["-n", &router, "link", "set", &rif, "netns", "1"]).unwrap();
            assert!(!link_exists(Some(&router), &rif));
            assert!(link_exists(Some(&ens), "eth0"));

            let recovery = reconcile(&config, std::slice::from_ref(&endpoint));
            let repaired = link_exists(Some(&router), &rif)
                && link_exists(Some(&ens), "eth0")
                && recovery.is_ok();
            remove_network(&network, std::slice::from_ref(&endpoint)).unwrap();
            assert!(
                repaired,
                "partial veth state was not repaired: {recovery:?}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::remove_network;
#[cfg(target_os = "linux")]
pub use linux::{doctor, endpoint_namespace, reconcile, remove_endpoint, run_in_endpoint};

#[cfg(not(target_os = "linux"))]
pub fn doctor() -> Vec<Diagnostic> {
    vec![Diagnostic {
        component: "Linux dataplane",
        available: false,
        detail: "local network operations require Linux or WSL2".into(),
    }]
}

#[cfg(not(target_os = "linux"))]
pub fn reconcile(_: &NetworkConfig, _: &[Endpoint]) -> Result<(), DataplaneError> {
    Err(DataplaneError::Unsupported)
}
#[cfg(not(target_os = "linux"))]
pub fn remove_endpoint(_: &Endpoint) -> Result<(), DataplaneError> {
    Err(DataplaneError::Unsupported)
}
#[cfg(not(target_os = "linux"))]
pub fn remove_network(_: &str, _: &[Endpoint]) -> Result<(), DataplaneError> {
    Err(DataplaneError::Unsupported)
}
#[cfg(not(target_os = "linux"))]
pub fn endpoint_namespace(_: &Endpoint) -> String {
    String::new()
}
#[cfg(not(target_os = "linux"))]
pub fn run_in_endpoint(_: &Endpoint, _: &[String]) -> Result<i32, DataplaneError> {
    Err(DataplaneError::Unsupported)
}
