#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this integration test as root (it creates Linux network namespaces)" >&2
  exit 2
fi

bin="${1:-target/debug/vnet}"
tmp="$(mktemp -d)"
db="$tmp/vnet.db"
network="vnetci$$"
server_pid=""

cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  "$bin" --db "$db" network delete "$network" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cat >"$tmp/allow.toml" <<EOF
[network]
name = "$network"
cidr = "10.250.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "front"
cidr = "10.250.1.0/24"

[[subnets]]
name = "back"
cidr = "10.250.2.0/24"

[[policies]]
name = "front-to-back-http"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18080]
action = "allow"
EOF

"$bin" --db "$db" apply "$tmp/allow.toml" >/dev/null
"$bin" --db "$db" endpoint create "$network" front client >/dev/null
"$bin" --db "$db" endpoint create "$network" back server >/dev/null
client_ns="$("$bin" --db "$db" endpoint namespace "$network" client)"
server_ns="$("$bin" --db "$db" endpoint namespace "$network" server)"

if [[ -n "$(ip -n "$client_ns" route show default)" ]]; then
  echo "endpoint unexpectedly has a default route" >&2
  exit 1
fi

ip netns exec "$server_ns" python3 -u -m http.server 18080 --bind 10.250.2.2 >/dev/null 2>&1 &
server_pid=$!
ready=false
for _ in $(seq 1 30); do
  if ip netns exec "$client_ns" curl -fsS --max-time 1 http://10.250.2.2:18080/ >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 0.1
done
if [[ "$ready" != true ]]; then
  echo "explicitly allowed flow did not connect" >&2
  exit 1
fi

cat >>"$tmp/allow.toml" <<EOF

[[policies]]
name = "front-to-back-icmp"
source = "front"
destination = "back"
protocol = "icmp"
action = "allow"
EOF
"$bin" --db "$db" apply "$tmp/allow.toml" >/dev/null
ip netns exec "$client_ns" ping -c 1 -W 2 -I 10.250.1.2 10.250.2.2 >/dev/null

set +e
"$bin" --db "$db" run --network "$network" --subnet front --name process-test -- /bin/sh -c 'exit 23'
run_status=$?
set -e
if [[ "$run_status" -ne 23 ]]; then
  echo "vnet run did not preserve the workload exit status (got $run_status)" >&2
  exit 1
fi

# A workload with network-admin capability cannot spoof another endpoint's source.
ip -n "$client_ns" addr add 10.250.1.200/32 dev eth0
if ip netns exec "$client_ns" curl --interface 10.250.1.200 -fsS --max-time 2 http://10.250.2.2:18080/ >/dev/null 2>&1; then
  echo "spoofed source address was accepted" >&2
  exit 1
fi
ip -n "$client_ns" addr del 10.250.1.200/32 dev eth0

# An explicit deny must override an allow with the same match.
cat >>"$tmp/allow.toml" <<EOF

[[policies]]
name = "deny-front-to-back-http"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18080]
action = "deny"
EOF
"$bin" --db "$db" apply "$tmp/allow.toml" >/dev/null
if ip netns exec "$client_ns" curl -fsS --max-time 2 http://10.250.2.2:18080/ >/dev/null 2>&1; then
  echo "explicit deny did not override allow" >&2
  exit 1
fi
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=""

network6="${network}v6"
cat >"$tmp/ipv6.toml" <<EOF
[network]
name = "$network6"
cidr = "fd00:250::/32"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "front"
cidr = "fd00:250:1::/64"

[[subnets]]
name = "back"
cidr = "fd00:250:2::/64"

[[policies]]
name = "front-to-back-http-v6"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18081]
action = "allow"
EOF
"$bin" --db "$db" apply "$tmp/ipv6.toml" >/dev/null
"$bin" --db "$db" endpoint create "$network6" front client >/dev/null
"$bin" --db "$db" endpoint create "$network6" back server >/dev/null
client6_ns="$("$bin" --db "$db" endpoint namespace "$network6" client)"
server6_ns="$("$bin" --db "$db" endpoint namespace "$network6" server)"
ip netns exec "$server6_ns" python3 -u -m http.server 18081 --bind fd00:250:2::1 >/dev/null 2>&1 &
server6_pid=$!
server_pid="$server6_pid"
ready6=false
for _ in $(seq 1 30); do
  if ip netns exec "$client6_ns" curl -gfsS --max-time 1 'http://[fd00:250:2::1]:18081/' >/dev/null 2>&1; then
    ready6=true
    break
  fi
  sleep 0.1
done
if [[ "$ready6" != true ]]; then
  echo "explicitly allowed IPv6 flow did not connect" >&2
  exit 1
fi
cat >>"$tmp/ipv6.toml" <<EOF

[[policies]]
name = "front-to-back-icmp-v6"
source = "front"
destination = "back"
protocol = "icmp"
action = "allow"
EOF
"$bin" --db "$db" apply "$tmp/ipv6.toml" >/dev/null
ip netns exec "$client6_ns" ping -6 -c 1 -W 2 -I fd00:250:1::1 fd00:250:2::1 >/dev/null

cat >>"$tmp/ipv6.toml" <<EOF

[[policies]]
name = "deny-front-to-back-http-v6"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18081]
action = "deny"
EOF
"$bin" --db "$db" apply "$tmp/ipv6.toml" >/dev/null
if ip netns exec "$client6_ns" curl -gfsS --max-time 2 'http://[fd00:250:2::1]:18081/' >/dev/null 2>&1; then
  echo "explicit IPv6 deny did not override allow" >&2
  exit 1
fi

kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=""
"$bin" --db "$db" network delete "$network6" >/dev/null

echo "local namespace integration passed (IPv4/IPv6 TCP and ICMP allow, deny precedence, anti-spoofing, no default egress, process exit status)"
