#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
source benchmarks/topology_common.sh
bin="${1:-$repo_root/target/release/vnet}"
out_dir="${2:-$repo_root/target/benchmarks}"
family="${3:-ipv4}"
duration="${4:-30}"
flows="${5:-1}"
warmup="${VNET_BENCH_WARMUP_SECONDS:-5}"
probes="${VNET_BENCH_RTT_PROBES:-100}"
iterations="${VNET_BENCH_ITERATIONS:-3}"
mtu="${VNET_BENCH_MTU:-1500}"
packet_bytes="${VNET_BENCH_UDP_PAYLOAD_BYTES:-1400}"
udp_rate="${VNET_BENCH_UDP_RATE:-10G}"

if [[ "$(id -u)" != 0 ]]; then
  echo "run as root (the benchmark creates Linux network namespaces)" >&2
  exit 2
fi
if [[ ! -x "$bin" ]]; then
  echo "vnet executable not found or not executable: $bin" >&2
  exit 2
fi
if [[ "$family" != ipv4 && "$family" != ipv6 && "$family" != both ]]; then
  echo "family must be ipv4, ipv6, or both" >&2
  exit 2
fi
if ! [[ "$duration" =~ ^[0-9]+$ ]] || (( duration < 1 || duration > 3600 )); then
  echo "duration must be an integer from 1 to 3600 seconds" >&2
  exit 2
fi
if ! [[ "$flows" =~ ^[0-9]+$ ]] || (( flows < 1 || flows > 128 )); then
  echo "parallel flows must be an integer from 1 to 128" >&2
  exit 2
fi
if ! python3 -c 'import sys; from benchmarks.offered_rate import validate_offered_rate; print(validate_offered_rate(sys.argv[1]))' "$udp_rate" >/dev/null; then
  echo "VNET_BENCH_UDP_RATE is invalid; use a positive integer with optional K, M, or G suffix, up to 1000G" >&2
  exit 2
fi
for value_name in warmup probes iterations mtu packet_bytes; do
  value="${!value_name}"
  if ! [[ "$value" =~ ^[0-9]+$ ]] || (( value < 1 )); then
    echo "$value_name must be a positive integer" >&2
    exit 2
  fi
done
if (( probes < 3 || probes > 10000 || iterations > 100 || mtu < 1280 || mtu > 65535 || packet_bytes < 64 || packet_bytes > mtu - 100 )); then
  echo "RTT probes, iterations, MTU, or UDP payload are outside supported bounds" >&2
  exit 2
fi
for tool in ip iperf3 ping python3; do
  command -v "$tool" >/dev/null || { echo "required tool not found: $tool" >&2; exit 2; }
done

mkdir -p "$out_dir"
route_cleanup() {
  local status="$1" ns pid cleanup_status=0
  creating_resource=1
  trap - EXIT
  if [[ -n "$measure_pid" ]]; then
    kill "$measure_pid" 2>/dev/null || true
    wait "$measure_pid" 2>/dev/null || true
    measure_pid=""
  fi
  for ns in "$client_ns" "$server_ns" "$routed_client" "$routed_router" "$routed_server" "$filtered_client" "$filtered_router" "$filtered_server"; do
    if [[ -n "$ns" ]]; then
      for pid in $(ip netns pids "$ns"); do
        kill -KILL "$pid" 2>/dev/null || true
      done
    fi
  done
  if (( vnet_dirty )) && ! bench_create "$bin" --db "$db" network delete "$network" >/dev/null; then
    printf 'could not remove benchmark network %s, retained its database at %s\n' "$network" "$db" >&2
    tmp=""
    (( status != 0 )) || status=1
  fi
  # Cleanup commands are shielded in the subshell. The runner still receives
  # a cancellation and exits before entering another address family.
  while :; do
    cleanup_status=0
    (bench_cleanup 0) || cleanup_status=$?
    case "$cleanup_status" in
      129|130|143) ;; # The signal arrived before the subshell installed its shield.
      *) break ;;
    esac
  done
  (( status != 0 )) || status="$cleanup_status"
  bench_resource_ready
  trap - INT TERM HUP
  return "$status"
}

route_mutation() {
  local status=0
  creating_resource=1
  bench_create "$@" || status=$?
  bench_resource_ready
  return "$status"
}

run_family() {
  local fam="$1" suffix_family src_sub dst_sub src_addr dst_addr native_src native_dst
  local policy_icmp output config endpoint_list status=0
  case "$fam" in
    ipv4)
      suffix_family=4; src_sub=bench-client; dst_sub=bench-server
      src_addr=10.248.1.2; dst_addr=10.248.2.2
      native_src=198.18.0.2; native_dst=198.18.0.1; policy_icmp=icmp
      ;;
    ipv6)
      suffix_family=6; src_sub=bench-client; dst_sub=bench-server
      src_addr=fd42:0:248:1::2; dst_addr=fd42:0:248:2::2
      native_src=fd80::2; native_dst=fd80::1; policy_icmp=icmp
      ;;
  esac

  bench_scope
  db="$tmp/vnet.db"
  network="vnetbench-${tag}-${suffix_family}"
  native_client="$tag-client"
  native_server="$tag-server"
  routed_client="$tag-routed-client"
  routed_router="$tag-routed-router"
  routed_server="$tag-routed-server"
  filtered_client="$tag-filtered-client"
  filtered_router="$tag-filtered-router"
  filtered_server="$tag-filtered-server"
  client_ns=""
  server_ns=""
  vnet_dirty=0
  trap 'route_cleanup "$?" || exit "$?"' EXIT
  config="$tmp/network.toml"
  output="$out_dir/routing-${fam}.json"

  if [[ "$fam" == ipv4 ]]; then
    cat >"$config" <<EOF
[network]
name = "$network"
cidr = "10.248.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "$src_sub"
cidr = "10.248.1.0/24"

[[subnets]]
name = "$dst_sub"
cidr = "10.248.2.0/24"
EOF
  else
    cat >"$config" <<EOF
[network]
name = "$network"
    cidr = "fd42:0:248::/48"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "$src_sub"
cidr = "fd42:0:248:1::/64"

[[subnets]]
name = "$dst_sub"
cidr = "fd42:0:248:2::/64"
EOF
  fi
  cat >>"$config" <<EOF

[[policies]]
name = "routing-benchmark-udp"
source = "$src_sub"
destination = "$dst_sub"
protocol = "udp"
ports = [5201]
action = "allow"

[[policies]]
name = "routing-benchmark-control"
source = "$src_sub"
destination = "$dst_sub"
protocol = "tcp"
ports = [5201]
action = "allow"

[[policies]]
name = "routing-benchmark-icmp"
source = "$src_sub"
destination = "$dst_sub"
protocol = "$policy_icmp"
action = "allow"
EOF

  vnet_dirty=1
  route_mutation "$bin" --db "$db" apply "$config" >/dev/null
  route_mutation "$bin" --db "$db" endpoint create "$network" "$src_sub" client >/dev/null
  route_mutation "$bin" --db "$db" endpoint create "$network" "$dst_sub" server >/dev/null
  endpoint_list="$("$bin" --db "$db" endpoint list --network "$network")"
  client_ns="$("$bin" --db "$db" endpoint namespace "$network" client)"
  server_ns="$("$bin" --db "$db" endpoint namespace "$network" server)"
  read -r src_addr dst_addr < <(python3 -c 'import json,sys; items=json.loads(sys.stdin.read()); print(next(e["address"] for e in items if e["name"]=="client"), next(e["address"] for e in items if e["name"]=="server"))' <<<"$endpoint_list")
  ip -n "$client_ns" link set dev eth0 mtu "$mtu"
  ip -n "$server_ns" link set dev eth0 mtu "$mtu"

  # Equivalent plain Linux path: a single veth pair between two namespaces.
  bench_namespace "$native_client"
  bench_namespace "$native_server"
  bench_veth "$native_client" eth0 "$native_server" eth0 "$mtu"
  if [[ "$fam" == ipv4 ]]; then
    ip -n "$native_client" addr add "$native_src/30" dev eth0
    ip -n "$native_server" addr add "$native_dst/30" dev eth0
  else
    ip -n "$native_client" -6 addr add "$native_src/64" dev eth0 nodad
    ip -n "$native_server" -6 addr add "$native_dst/64" dev eth0 nodad
  fi

  # Topology-matched Linux reference: endpoint namespaces route through a
  # dedicated router namespace over two veth links, like the vNET datapath.
  bench_namespace "$routed_client"
  bench_namespace "$routed_router"
  bench_namespace "$routed_server"
  bench_veth "$routed_client" eth0 "$routed_router" client0 "$mtu"
  bench_veth "$routed_router" server0 "$routed_server" eth0 "$mtu"
  if [[ "$fam" == "ipv4" ]]; then
    ip -n "$routed_client" addr add 198.18.1.2/30 dev eth0
    ip -n "$routed_router" addr add 198.18.1.1/30 dev client0
    ip -n "$routed_router" addr add 198.18.2.1/30 dev server0
    ip -n "$routed_server" addr add 198.18.2.2/30 dev eth0
    ip -n "$routed_client" route add 198.18.2.0/30 via 198.18.1.1
    ip -n "$routed_server" route add 198.18.1.0/30 via 198.18.2.1
    bench_forwarding "$routed_router" ipv4
  else
    ip -n "$routed_client" -6 addr add fd80:1::2/64 dev eth0 nodad
    ip -n "$routed_router" -6 addr add fd80:1::1/64 dev client0 nodad
    ip -n "$routed_router" -6 addr add fd80:2::1/64 dev server0 nodad
    ip -n "$routed_server" -6 addr add fd80:2::2/64 dev eth0 nodad
    ip -n "$routed_client" -6 route add fd80:2::/64 via fd80:1::1
    ip -n "$routed_server" -6 route add fd80:1::/64 via fd80:2::1
    bench_forwarding "$routed_router" ipv6
  fi

  # A second routed topology carries a stateful allow rule, keeping the
  # routing-only reference firewall-free for cost attribution.
  bench_namespace "$filtered_client"
  bench_namespace "$filtered_router"
  bench_namespace "$filtered_server"
  bench_veth "$filtered_client" eth0 "$filtered_router" client0 "$mtu"
  bench_veth "$filtered_router" server0 "$filtered_server" eth0 "$mtu"
  if [[ "$fam" == "ipv4" ]]; then
    ip -n "$filtered_client" addr add 198.18.11.2/30 dev eth0
    ip -n "$filtered_router" addr add 198.18.11.1/30 dev client0
    ip -n "$filtered_router" addr add 198.18.12.1/30 dev server0
    ip -n "$filtered_server" addr add 198.18.12.2/30 dev eth0
    ip -n "$filtered_client" route add 198.18.12.0/30 via 198.18.11.1
    ip -n "$filtered_server" route add 198.18.11.0/30 via 198.18.12.1
    bench_forwarding "$filtered_router" ipv4
    ip netns exec "$filtered_router" nft -f - <<'EOF'
table inet vnetbench {
    chain ingress {
        type filter hook prerouting priority raw; policy accept;
        iifname "client0" ip saddr != 198.18.11.2 ip saddr != 198.18.11.1 drop
        iifname "server0" ip saddr != 198.18.12.2 ip saddr != 198.18.12.1 drop
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state new ip saddr 198.18.11.0/30 ip daddr 198.18.12.0/30 udp dport 5201 counter accept
        ct state established ct direction original ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol udp udp dport 5201 counter accept
        ct state established ct direction reply ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol udp udp sport 5201 counter accept
        ct state related ct direction reply ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol udp counter accept
        ct state new ip saddr 198.18.11.0/30 ip daddr 198.18.12.0/30 tcp dport 5201 counter accept
        ct state established ct direction original ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol tcp tcp dport 5201 counter accept
        ct state established ct direction reply ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol tcp tcp sport 5201 counter accept
        ct state related ct direction reply ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol tcp counter accept
        ct state new ip saddr 198.18.11.0/30 ip daddr 198.18.12.0/30 ip protocol icmp counter accept
        ct state established ct direction original ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol icmp ip protocol icmp counter accept
        ct state established ct direction reply ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol icmp ip protocol icmp counter accept
        ct state related ct direction reply ct original ip saddr 198.18.11.0/30 ct original ip daddr 198.18.12.0/30 ct original protocol icmp counter accept
    }
}
EOF
  else
    ip -n "$filtered_client" -6 addr add fd80:11::2/64 dev eth0 nodad
    ip -n "$filtered_router" -6 addr add fd80:11::1/64 dev client0 nodad
    ip -n "$filtered_router" -6 addr add fd80:12::1/64 dev server0 nodad
    ip -n "$filtered_server" -6 addr add fd80:12::2/64 dev eth0 nodad
    ip -n "$filtered_client" -6 route add fd80:12::/64 via fd80:11::1
    ip -n "$filtered_server" -6 route add fd80:11::/64 via fd80:12::1
    bench_forwarding "$filtered_router" ipv6
    ip netns exec "$filtered_router" nft -f - <<'EOF'
table inet vnetbench {
    chain ingress {
        type filter hook prerouting priority raw; policy accept;
        iifname "client0" ip6 saddr != fd80:11::2 ip6 saddr != fd80:11::1 ip6 saddr != fe80::/10 ip6 saddr != :: drop
        iifname "server0" ip6 saddr != fd80:12::2 ip6 saddr != fd80:12::1 ip6 saddr != fe80::/10 ip6 saddr != :: drop
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state new ip6 saddr fd80:11::/64 ip6 daddr fd80:12::/64 udp dport 5201 counter accept
        ct state established ct direction original ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol udp udp dport 5201 counter accept
        ct state established ct direction reply ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol udp udp sport 5201 counter accept
        ct state related ct direction reply ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol udp counter accept
        ct state new ip6 saddr fd80:11::/64 ip6 daddr fd80:12::/64 tcp dport 5201 counter accept
        ct state established ct direction original ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol tcp tcp dport 5201 counter accept
        ct state established ct direction reply ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol tcp tcp sport 5201 counter accept
        ct state related ct direction reply ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol tcp counter accept
        ct state new ip6 saddr fd80:11::/64 ip6 daddr fd80:12::/64 meta l4proto ipv6-icmp counter accept
        ct state established ct direction original ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol ipv6-icmp meta l4proto ipv6-icmp counter accept
        ct state established ct direction reply ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol ipv6-icmp meta l4proto ipv6-icmp counter accept
        ct state related ct direction reply ct original ip6 saddr fd80:11::/64 ct original ip6 daddr fd80:12::/64 ct original protocol ipv6-icmp counter accept
    }
}
EOF
  fi

  creating_resource=1
  python3 - "$output" "$fam" "$network" "$client_ns" "$server_ns" "$native_client" "$native_server" "$routed_client" "$routed_server" "$filtered_client" "$filtered_server" "$src_addr" "$dst_addr" "$native_src" "$native_dst" "$duration" "$flows" "$warmup" "$probes" "$iterations" "$mtu" "$packet_bytes" "$udp_rate" <<'PY' &
import json
import signal
import subprocess
import sys
import time
from benchmarks.common import summarize, write_result
from benchmarks.iperf_result import parse_iperf3
from benchmarks.rtt_result import parse_ping

CANCEL_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

def interrupt(signum, _frame):
    signal.pthread_sigmask(signal.SIG_BLOCK, CANCEL_SIGNALS)
    raise SystemExit(128 + signum)

for signum in CANCEL_SIGNALS:
    signal.signal(signum, interrupt)

(output, family, network, vnet_client, vnet_server, native_client, native_server,
 routed_client, routed_server,
 filtered_client, filtered_server,
 vnet_source, vnet_destination, native_source, native_destination, duration,
 flows, warmup, probes, iterations, mtu, packet_bytes, udp_rate) = sys.argv[1:]
duration, flows, warmup, probes, iterations, mtu, packet_bytes = map(
    int, (duration, flows, warmup, probes, iterations, mtu, packet_bytes))
paths = [("linux_direct", native_client, native_server, native_destination),
         ("linux_routed", routed_client, routed_server,
          "fd80:2::2" if family == "ipv6" else "198.18.2.2"),
         ("linux_filtered", filtered_client, filtered_server,
          "fd80:12::2" if family == "ipv6" else "198.18.12.2"),
         ("vnet", vnet_client, vnet_server, vnet_destination)]
samples = []

def run(ns, args, stdout=None):
    return subprocess.run(["ip", "netns", "exec", ns, *args], check=True,
                          text=True, capture_output=stdout is None, stdout=stdout)

for iteration in range(iterations):
    start = iteration % len(paths)
    ordered_paths = paths[start:] + paths[:start]
    for datapath, client, server, destination in ordered_paths:
        run(client, ["ping", f"-{4 if family == 'ipv4' else 6}", "-c", "1", "-W", "2", destination])
        for interval, measured in ((warmup, False), (duration, True)):
            with subprocess.Popen(["ip", "netns", "exec", server, "iperf3", "-s", "-1"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server_proc:
                try:
                    time.sleep(0.15)
                    command = ["ip", "netns", "exec", client, "iperf3", "-c", destination,
                               "-u", "-b", udp_rate, "-l", str(packet_bytes), "-t", str(interval),
                               "-P", str(flows)]
                    if measured:
                        command.append("-J")
                    completed = subprocess.run(command, check=True, capture_output=True, text=True)
                    server_proc.wait(timeout=10)
                finally:
                    server_proc.kill()
            if measured:
                metrics = parse_iperf3(completed.stdout)
                samples.append({"datapath": datapath, "iteration": iteration + 1, **metrics})
for datapath, client, server, destination in paths:
    ping = run(client, ["ping", f"-{4 if family == 'ipv4' else 6}", "-n", "-i", "0.01",
                        "-c", str(probes), destination])
    rtt = parse_ping(ping.stdout + ping.stderr)
    for sample in samples:
        if sample["datapath"] == datapath:
            sample["rtt_ms"] = rtt["rtt_ms"]
            sample["rtt_packet_loss_percent"] = rtt["loss_percent"]
            sample["rtt_probe_count"] = rtt["probe_count"]

rates = {path: [sample["throughput_mbps"] for sample in samples if sample["datapath"] == path]
         for path in ("linux_direct", "linux_routed", "linux_filtered", "vnet")}
baseline_mean = sum(rates["linux_routed"]) / len(rates["linux_routed"])
direct_mean = sum(rates["linux_direct"]) / len(rates["linux_direct"])
filtered_mean = sum(rates["linux_filtered"]) / len(rates["linux_filtered"])
vnet_mean = sum(rates["vnet"]) / len(rates["vnet"])
summary = {
    "throughput_mbps": {path: summarize(values) for path, values in rates.items()},
    "vnet_to_linux_routed_baseline_throughput_ratio": vnet_mean / baseline_mean if baseline_mean else None,
    "vnet_to_linux_filtered_baseline_throughput_ratio": vnet_mean / filtered_mean if filtered_mean else None,
    "linux_routed_to_direct_throughput_ratio": baseline_mean / direct_mean if direct_mean else None,
    "linux_filtered_to_routed_throughput_ratio": filtered_mean / baseline_mean if baseline_mean else None,
    "proposed_target_ratio": 0.95,
    "target_met_on_this_host": bool(filtered_mean and vnet_mean / filtered_mean >= 0.95),
}
scenario = {
    "name": "native_routing_comparison",
    "network": network,
    "family": family,
    "mtu_bytes": mtu,
    "udp_payload_bytes": packet_bytes,
    "parallel_flows": flows,
    "warmup_seconds": warmup,
    "measurement_seconds": duration,
    "iterations_per_path": iterations,
    "rtt_probes_per_path": probes,
    "iperf_protocol": "UDP",
    "iperf_bandwidth_mode": "bounded_offered_rate",
    "offered_udp_rate": udp_rate,
    "paths": ["linux_direct", "linux_routed", "linux_filtered", "vnet"],
    "note": "linux_direct is a single-veth reference; linux_routed matches the two-veth, three-namespace topology without firewall policy; linux_filtered matches the vNET benchmark config's endpoint anti-spoof rules and stateful UDP/TCP/ICMP policies; measured traffic is UDP. vnet includes its full router plumbing and nftables policy. Path order rotates each iteration. WSL and Docker results are virtualized diagnostics, not native-host acceptance.",
}
write_result(output, scenario, samples, summary)
print(json.dumps({"output": output, "summary": summary}, indent=2))
PY
  measure_pid=$!
  bench_resource_ready
  wait "$measure_pid" || status=$?
  measure_pid=""
  route_cleanup "$status"
}

case "$family" in
  ipv4) run_family ipv4 ;;
  ipv6) run_family ipv6 ;;
  both) run_family ipv4; run_family ipv6 ;;
esac
