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
overlap_server_pid=""
overlap_network=""

cleanup() {
  if [[ -n "$overlap_server_pid" ]]; then
    kill "$overlap_server_pid" 2>/dev/null || true
    wait "$overlap_server_pid" 2>/dev/null || true
  fi
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  "$bin" --db "$db" network delete "$network" >/dev/null 2>&1 || true
  if [[ -n "$overlap_network" ]]; then
    "$bin" --db "$db" network delete "$overlap_network" >/dev/null 2>&1 || true
  fi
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

mkdir -p "$tmp/original" "$tmp/overlap"
printf 'original network\n' >"$tmp/original/index.html"
printf 'overlapping network\n' >"$tmp/overlap/index.html"
ip netns exec "$server_ns" python3 -u -m http.server 18080 --bind 10.250.2.2 --directory "$tmp/original" >/dev/null 2>&1 &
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

assert_policy_counter() {
  local policy="$1"
  local output
  output="$("$bin" --db "$db" stats --live)"
  if ! grep -F "$network/$policy: packets=" <<<"$output" | grep -Eq 'packets=[1-9][0-9]* bytes=[1-9][0-9]*'; then
    echo "live policy counters did not report traffic for $policy" >&2
    echo "$output" >&2
    exit 1
  fi
}

# Check both an allowed flow and an explicitly denied flow against the live
# kernel counters, not just the parser's synthetic nftables fixture.
assert_policy_counter "front-to-back-http"

assert_prometheus_policy_counter() {
  local policy="$1"
  local output
  output="$("$bin" --db "$db" stats --live --format prometheus)"
  if ! grep -F "vnet_policy_packets{network=\"$network\",policy=\"$policy\"}" <<<"$output" | grep -Eq ' [1-9][0-9]*$'; then
    echo "Prometheus output did not report packets for $policy" >&2
    echo "$output" >&2
    exit 1
  fi
  if ! grep -F "vnet_policy_bytes{network=\"$network\",policy=\"$policy\"}" <<<"$output" | grep -Eq ' [1-9][0-9]*$'; then
    echo "Prometheus output did not report bytes for $policy" >&2
    echo "$output" >&2
    exit 1
  fi
}

assert_prometheus_policy_counter "front-to-back-http"

# Two independent routing namespaces can own identical prefixes and addresses.
# Each client must reach its own endpoint and never the same-address peer in the
# other network context.
overlap_network="${network}o"
cat >"$tmp/overlap.toml" <<EOF
[network]
name = "$overlap_network"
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
"$bin" --db "$db" apply "$tmp/overlap.toml" >/dev/null
"$bin" --db "$db" endpoint create "$overlap_network" front client >/dev/null
"$bin" --db "$db" endpoint create "$overlap_network" back server >/dev/null
client_overlap_ns="$("$bin" --db "$db" endpoint namespace "$overlap_network" client)"
server_overlap_ns="$("$bin" --db "$db" endpoint namespace "$overlap_network" server)"
ip netns exec "$server_overlap_ns" python3 -u -m http.server 18080 --bind 10.250.2.2 --directory "$tmp/overlap" >/dev/null 2>&1 &
overlap_server_pid=$!
for _ in $(seq 1 30); do
  if ip netns exec "$client_overlap_ns" curl -fsS --max-time 1 http://10.250.2.2:18080/ >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
original_response="$(ip netns exec "$client_ns" curl -fsS --max-time 2 http://10.250.2.2:18080/)"
overlap_response="$(ip netns exec "$client_overlap_ns" curl -fsS --max-time 2 http://10.250.2.2:18080/)"
if [[ "$original_response" != "original network" || "$overlap_response" != "overlapping network" ]]; then
  echo "overlapping networks did not stay in separate routing contexts" >&2
  exit 1
fi
kill "$overlap_server_pid" 2>/dev/null || true
wait "$overlap_server_pid" 2>/dev/null || true
overlap_server_pid=""
"$bin" --db "$db" network delete "$overlap_network" >/dev/null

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

# A signal sent to vnet run is forwarded to the workload; the endpoint is
# removed before vnet exits instead of leaving stale network state behind.
"$bin" --db "$db" run --network "$network" --subnet front --name signal-test -- /bin/sleep 30 >/dev/null 2>&1 &
run_pid=$!
signal_ns=""
signal_ready=false
for _ in $(seq 1 100); do
  if signal_ns="$("$bin" --db "$db" endpoint namespace "$network" signal-test 2>/dev/null)"; then
    if ip netns pids "$signal_ns" 2>/dev/null | xargs -r ps -o comm= -p | grep -qx sleep; then
      signal_ready=true
      break
    fi
  fi
  if ! kill -0 "$run_pid" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
if [[ "$signal_ready" != true ]]; then
  echo "vnet run did not start its signal-test workload" >&2
  exit 1
fi
kill -TERM "$run_pid"
set +e
wait "$run_pid"
signal_status=$?
set -e
if [[ "$signal_status" -eq 0 ]] || "$bin" --db "$db" endpoint namespace "$network" signal-test >/dev/null 2>&1; then
  echo "signaled vnet run did not preserve termination and clean up its endpoint" >&2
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
assert_policy_counter "deny-front-to-back-http"
assert_prometheus_policy_counter "deny-front-to-back-http"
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

# A configured IPv6 allow must not permit a workload to spoof another source.
ip -n "$client6_ns" addr add fd00:250:1::200/128 dev eth0
if ip netns exec "$client6_ns" curl -g --interface fd00:250:1::200 -fsS --max-time 2 'http://[fd00:250:2::1]:18081/' >/dev/null 2>&1; then
  echo "spoofed IPv6 source address was accepted" >&2
  exit 1
fi
ip -n "$client6_ns" addr del fd00:250:1::200/128 dev eth0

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

echo "local namespace integration passed (IPv4/IPv6 TCP and ICMP allow, overlapping-network isolation, IPv4/IPv6 anti-spoofing, deny precedence, no default egress, process and signal cleanup)"
