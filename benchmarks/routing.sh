#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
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
udp_rate=10G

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
suffix="$$"
tmp=""
db=""
network=""
native_client=""
native_server=""
client_ns=""
server_ns=""

cleanup() {
  if [[ -n "$tmp" ]]; then
    for ns in "$client_ns" "$server_ns" "$native_client" "$native_server"; do
      if [[ -n "$ns" ]] && ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then
        ip netns pids "$ns" | xargs -r kill 2>/dev/null || true
      fi
    done
    ip netns del "$native_client" 2>/dev/null || true
    ip netns del "$native_server" 2>/dev/null || true
    "$bin" --db "$db" network delete "$network" >/dev/null 2>&1 || true
    rm -rf -- "$tmp"
  fi
}
trap cleanup EXIT INT TERM

run_family() {
  local fam="$1" suffix_family src_sub dst_sub src_addr dst_addr native_src native_dst
  local policy_icmp output config endpoint_list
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

  tmp="$(mktemp -d)"
  db="$tmp/vnet.db"
  network="vnetbench${suffix}${suffix_family}"
  native_client="vbnc${suffix}"
  native_server="vbns${suffix}"
  client_ns=""
  server_ns=""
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

  "$bin" --db "$db" apply "$config" >/dev/null
  "$bin" --db "$db" endpoint create "$network" "$src_sub" client >/dev/null
  "$bin" --db "$db" endpoint create "$network" "$dst_sub" server >/dev/null
  endpoint_list="$("$bin" --db "$db" endpoint list --network "$network")"
  client_ns="$("$bin" --db "$db" endpoint namespace "$network" client)"
  server_ns="$("$bin" --db "$db" endpoint namespace "$network" server)"
  read -r src_addr dst_addr < <(python3 -c 'import json,sys; items=json.loads(sys.stdin.read()); print(next(e["address"] for e in items if e["name"]=="client"), next(e["address"] for e in items if e["name"]=="server"))' <<<"$endpoint_list")
  ip -n "$client_ns" link set dev eth0 mtu "$mtu"
  ip -n "$server_ns" link set dev eth0 mtu "$mtu"

  # Equivalent plain Linux path: a single veth pair between two namespaces.
  ip netns add "$native_client"
  ip netns add "$native_server"
  ip link add "vbc${suffix_family}${suffix}" type veth peer name "vbs${suffix_family}${suffix}"
  ip link set "vbc${suffix_family}${suffix}" netns "$native_client"
  ip link set "vbs${suffix_family}${suffix}" netns "$native_server"
  ip -n "$native_client" link set lo up
  ip -n "$native_server" link set lo up
  ip -n "$native_client" link set "vbc${suffix_family}${suffix}" mtu "$mtu" up
  ip -n "$native_server" link set "vbs${suffix_family}${suffix}" mtu "$mtu" up
  if [[ "$fam" == ipv4 ]]; then
    ip -n "$native_client" addr add "$native_src/30" dev "vbc${suffix_family}${suffix}"
    ip -n "$native_server" addr add "$native_dst/30" dev "vbs${suffix_family}${suffix}"
  else
    ip -n "$native_client" -6 addr add "$native_src/64" dev "vbc${suffix_family}${suffix}" nodad
    ip -n "$native_server" -6 addr add "$native_dst/64" dev "vbs${suffix_family}${suffix}" nodad
  fi

  python3 - "$output" "$fam" "$network" "$client_ns" "$server_ns" "$native_client" "$native_server" "$src_addr" "$dst_addr" "$native_src" "$native_dst" "$duration" "$flows" "$warmup" "$probes" "$iterations" "$mtu" "$packet_bytes" "$udp_rate" <<'PY'
import json
import subprocess
import sys
import time
from benchmarks.common import summarize, write_result
from benchmarks.iperf_result import parse_iperf3
from benchmarks.rtt_result import parse_ping

(output, family, network, vnet_client, vnet_server, native_client, native_server,
 vnet_source, vnet_destination, native_source, native_destination, duration,
 flows, warmup, probes, iterations, mtu, packet_bytes, udp_rate) = sys.argv[1:]
duration, flows, warmup, probes, iterations, mtu, packet_bytes = map(
    int, (duration, flows, warmup, probes, iterations, mtu, packet_bytes))
paths = [("linux_baseline", native_client, native_server, native_destination),
         ("vnet", vnet_client, vnet_server, vnet_destination)]
samples = []

def run(ns, args, stdout=None):
    return subprocess.run(["ip", "netns", "exec", ns, *args], check=True,
                          text=True, capture_output=stdout is None, stdout=stdout)

for datapath, client, server, destination in paths:
    run(client, ["ping", f"-{4 if family == 'ipv4' else 6}", "-c", "1", "-W", "2", destination])
    for iteration in range(iterations):
        for interval, measured in ((warmup, False), (duration, True)):
            server_proc = subprocess.Popen(["ip", "netns", "exec", server, "iperf3", "-s", "-1"],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.15)
            command = ["ip", "netns", "exec", client, "iperf3", "-c", destination,
                       "-u", "-b", udp_rate, "-l", str(packet_bytes), "-t", str(interval),
                       "-P", str(flows)]
            if measured:
                command.append("-J")
            completed = subprocess.run(command, check=True, capture_output=True, text=True)
            server_proc.wait(timeout=10)
            if measured:
                metrics = parse_iperf3(completed.stdout)
                samples.append({"datapath": datapath, "iteration": iteration + 1, **metrics})
    ping = run(client, ["ping", f"-{4 if family == 'ipv4' else 6}", "-n", "-i", "0.01",
                        "-c", str(probes), destination])
    rtt = parse_ping(ping.stdout + ping.stderr)
    for sample in samples:
        if sample["datapath"] == datapath:
            sample["rtt_ms"] = rtt["rtt_ms"]
            sample["rtt_packet_loss_percent"] = rtt["loss_percent"]
            sample["rtt_probe_count"] = rtt["probe_count"]

rates = {path: [sample["throughput_mbps"] for sample in samples if sample["datapath"] == path]
         for path in ("linux_baseline", "vnet")}
baseline_mean = sum(rates["linux_baseline"]) / len(rates["linux_baseline"])
vnet_mean = sum(rates["vnet"]) / len(rates["vnet"])
summary = {
    "throughput_mbps": {path: summarize(values) for path, values in rates.items()},
    "vnet_to_linux_baseline_throughput_ratio": vnet_mean / baseline_mean if baseline_mean else None,
    "proposed_target_ratio": 0.95,
    "target_met_on_this_host": bool(baseline_mean and vnet_mean / baseline_mean >= 0.95),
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
    "paths": ["linux_baseline", "vnet"],
    "note": "Native baseline is a same-host Linux veth pair; virtualized hosts are labeled in host metadata.",
}
write_result(output, scenario, samples, summary)
print(json.dumps({"output": output, "summary": summary}, indent=2))
PY

  cleanup
  tmp=""; db=""; network=""; native_client=""; native_server=""; client_ns=""; server_ns=""
}

case "$family" in
  ipv4) run_family ipv4 ;;
  ipv6) run_family ipv6 ;;
  both) run_family ipv4; run_family ipv6 ;;
esac
