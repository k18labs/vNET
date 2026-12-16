#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this integration test as root (it creates Linux network namespaces)" >&2
  exit 2
fi

bin="${1:-target/debug/vnet}"
agent="${2:-target/debug/vnet-agent}"
tmp="$(mktemp -d)"
db="$tmp/vnet.db"
network="vnetdrift$$"
routers_before="$(ip netns list | awk '$1 ~ /^vnet-r-/ {print $1}')"
router=""
agent_pid=""
host_v4="$(cat /proc/sys/net/ipv4/ip_forward)"
host_v6="$(cat /proc/sys/net/ipv6/conf/all/forwarding)"
host_firewall="$tmp/host-firewall.before"
nft -s list ruleset >"$host_firewall"

cleanup() {
  if [[ -n "$agent_pid" ]]; then
    kill "$agent_pid" 2>/dev/null || true
    wait "$agent_pid" 2>/dev/null || true
  fi
  "$bin" --db "$db" network delete "$network" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cat >"$tmp/network.toml" <<EOF
[network]
name = "$network"
cidr = "10.252.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "workloads"
cidr = "10.252.1.0/24"

[[policies]]
name = "allow-http"
source = "workloads"
destination = "workloads"
protocol = "tcp"
ports = [18080]
action = "allow"
EOF

"$bin" --db "$db" apply "$tmp/network.toml" >/dev/null
routers_after="$(ip netns list | awk '$1 ~ /^vnet-r-/ {print $1}')"
while IFS= read -r candidate; do
  [[ -n "$candidate" ]] || continue
  if ! grep -Fxq "$candidate" <<<"$routers_before"; then router="$candidate"; fi
done <<<"$routers_after"
[[ -n "$router" ]] || { echo "could not find router namespace created by test network" >&2; exit 1; }
"$bin" --db "$db" endpoint create "$network" workloads worker >/dev/null
endpoint_ns="$("$bin" --db "$db" endpoint namespace "$network" worker)"
endpoint_ip="10.252.1.2"

start_agent() {
  "$agent" --db "$db" --interval-ms 250 >"$tmp/agent.log" 2>&1 &
  agent_pid=$!
}
wait_for() {
  local check="$1"
  for _ in $(seq 1 100); do
    if "$check"; then return 0; fi
    sleep 0.1
  done
  echo "agent did not repair drift: $check" >&2
  cat "$tmp/agent.log" >&2
  return 1
}
forwarding() {
  ip netns exec "$router" sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding
}
forwarding_enabled() { [[ "$(forwarding)" == $'1\n1' ]]; }
firewall_ready() { ip netns exec "$router" nft list table inet vnet >/dev/null 2>&1; }
router_host_route_ready() {
  ip -n "$router" -j -4 route show table main | python3 -c 'import json,sys; ip=sys.argv[1]; sys.exit(0 if any(x.get("dst") in (ip,ip+"/32") for x in json.load(sys.stdin)) else 1)' "$endpoint_ip"
}
endpoint_link_ready() {
  ip -j -n "$endpoint_ns" link show dev eth0 | python3 -c 'import json,sys; sys.exit(0 if "UP" in json.load(sys.stdin)[0]["flags"] else 1)'
}
endpoint_address_ready() {
  ip -j -n "$endpoint_ns" addr show dev eth0 | python3 -c 'import json,sys; x=json.load(sys.stdin)[0]; sys.exit(0 if any(a.get("local")==sys.argv[1] and a.get("prefixlen")==32 for a in x.get("addr_info",[])) else 1)' "$endpoint_ip"
}
endpoint_route_ready() {
  ip -n "$endpoint_ns" -j -4 route show table main | python3 -c 'import json,sys; sys.exit(0 if any(x.get("dst")=="10.252.0.0/16" and x.get("dev")=="eth0" for x in json.load(sys.stdin)) else 1)'
}
router_link_ready() {
  ip -j -n "$router" link show dev "$host_route" | python3 -c 'import json,sys; sys.exit(0 if "UP" in json.load(sys.stdin)[0]["flags"] else 1)'
}

start_agent
wait_for forwarding_enabled
wait_for firewall_ready
host_route="$(ip -n "$router" -j -4 route show table main | python3 -c 'import json,sys; ip=sys.argv[1]; rows=[x for x in json.load(sys.stdin) if x.get("dst") in (ip,ip+"/32")]; print(rows[0]["dev"] if len(rows)==1 else "")' "$endpoint_ip")"
[[ -n "$host_route" ]] || { echo "endpoint router host route missing before mutation" >&2; exit 1; }

# Firewall drift must trigger the unchanged revision. If policy installation
# is unavailable, the dataplane's injected-failure test checks that forwarding
# remains disabled. Here the agent repairs a missing table on the first retry.
ip netns exec "$router" nft delete table inet vnet
wait_for firewall_ready
wait_for forwarding_enabled

# Direct IPv4 and IPv6 forwarding drift without a revision change is detected
# together and repaired. The agent's staged reconciliation disables both
# private forwarding families before it rebuilds policy.
ip netns exec "$router" sysctl -q -w net.ipv4.ip_forward=0
ip netns exec "$router" sysctl -q -w net.ipv6.conf.all.forwarding=0
wait_for forwarding_enabled

# Link state, assigned workload address, router host route and endpoint subnet
# route each participate in the unchanged-revision health check.
ip -n "$endpoint_ns" link set eth0 down
wait_for endpoint_link_ready

ip -n "$endpoint_ns" addr del "$endpoint_ip/32" dev eth0
wait_for endpoint_address_ready

ip -n "$router" link set "$host_route" down
wait_for router_link_ready

ip -n "$router" route del "$endpoint_ip/32" dev "$host_route"
wait_for router_host_route_ready

ip -n "$endpoint_ns" route del 10.252.0.0/16
wait_for endpoint_route_ready

[[ "$(cat /proc/sys/net/ipv4/ip_forward)" == "$host_v4" ]] || { echo "agent changed host IPv4 forwarding" >&2; exit 1; }
[[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" == "$host_v6" ]] || { echo "agent changed host IPv6 forwarding" >&2; exit 1; }
nft -s list ruleset >"$tmp/host-firewall.after"
cmp -s "$host_firewall" "$tmp/host-firewall.after" || { echo "agent changed host firewall state" >&2; exit 1; }

echo "local same-revision drift integration passed (firewall, dual-stack forwarding, endpoint link/address/routes; unchanged host state)"
