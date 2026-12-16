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
other_server_pid=""
probe_server_pid=""
overlap_server_pid=""
stream_server_pid=""
stream_client_pid=""
overlap_network=""

cleanup() {
  if [[ -n "$overlap_server_pid" ]]; then
    kill "$overlap_server_pid" 2>/dev/null || true
    wait "$overlap_server_pid" 2>/dev/null || true
  fi
  if [[ -n "$stream_client_pid" ]]; then
    kill "$stream_client_pid" 2>/dev/null || true
    wait "$stream_client_pid" 2>/dev/null || true
  fi
  if [[ -n "$stream_server_pid" ]]; then
    kill "$stream_server_pid" 2>/dev/null || true
    wait "$stream_server_pid" 2>/dev/null || true
  fi
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [[ -n "$other_server_pid" ]]; then
    kill "$other_server_pid" 2>/dev/null || true
    wait "$other_server_pid" 2>/dev/null || true
  fi
  if [[ -n "$probe_server_pid" ]]; then
    kill "$probe_server_pid" 2>/dev/null || true
    wait "$probe_server_pid" 2>/dev/null || true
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

[[policies]]
name = "front-to-back-stream"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18083]
action = "allow"
EOF

"$bin" --db "$db" apply "$tmp/allow.toml" >/dev/null
"$bin" --db "$db" endpoint create "$network" front client >/dev/null
"$bin" --db "$db" endpoint create "$network" front other-client >/dev/null
"$bin" --db "$db" endpoint create "$network" back server >/dev/null
"$bin" --db "$db" endpoint create "$network" back other-server >/dev/null
client_id="$("$bin" --db "$db" endpoint list --network "$network" | python3 -c 'import json,sys; print(next(e["id"] for e in json.load(sys.stdin) if e["name"] == "client"))')"
server_id="$("$bin" --db "$db" endpoint list --network "$network" | python3 -c 'import json,sys; print(next(e["id"] for e in json.load(sys.stdin) if e["name"] == "server"))')"
python3 - "$tmp/allow.toml" "$client_id" "$server_id" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
text = text.replace(
    'source = "front"\ndestination = "back"',
    f'source = "front"\nsource_endpoint_id = "{sys.argv[2]}"\ndestination = "back"\ndestination_endpoint_id = "{sys.argv[3]}"',
    1,
)
text += f'''\n[[policies]]\nname = "selected-incarnation-probe"\nsource = "front"\nsource_endpoint_id = "{sys.argv[2]}"\ndestination = "back"\ndestination_endpoint_id = "{sys.argv[3]}"\nprotocol = "tcp"\nports = [18082]\naction = "allow"\n'''
path.write_text(text)
PY
"$bin" --db "$db" apply "$tmp/allow.toml" >/dev/null
client_ns="$("$bin" --db "$db" endpoint namespace "$network" client)"
other_client_ns="$("$bin" --db "$db" endpoint namespace "$network" other-client)"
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
ip netns exec "$server_ns" python3 -u -m http.server 18082 --bind 10.250.2.2 --directory "$tmp/original" >/dev/null 2>&1 &
probe_server_pid=$!
other_server_ns="$("$bin" --db "$db" endpoint namespace "$network" other-server)"
ip netns exec "$other_server_ns" python3 -u -m http.server 18080 --bind 10.250.2.3 --directory "$tmp/original" >/dev/null 2>&1 &
other_server_pid=$!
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
if ! ip netns exec "$client_ns" curl -fsS --max-time 2 http://10.250.2.2:18082/ >/dev/null 2>&1; then
  echo "endpoint identity probe was not allowed before endpoint replacement" >&2
  exit 1
fi
if ip netns exec "$other_client_ns" curl -fsS --max-time 2 http://10.250.2.2:18080/ >/dev/null 2>&1; then
  echo "source endpoint policy admitted a different endpoint in the same subnet" >&2
  exit 1
fi
if ip netns exec "$client_ns" curl -fsS --max-time 2 http://10.250.2.3:18080/ >/dev/null 2>&1; then
  echo "destination endpoint policy admitted a different endpoint in the same subnet" >&2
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
ip netns exec "$server_ns" python3 -u tests/integration/policy_flow_probe.py server \
  10.250.2.2 18083 "$tmp/stream-listening" "$tmp/stream-release" >/dev/null 2>&1 &
stream_server_pid=$!
for _ in $(seq 1 30); do
  [[ -e "$tmp/stream-listening" ]] && break
  sleep 0.1
done
if [[ ! -e "$tmp/stream-listening" ]]; then
  echo "established-flow probe server did not start" >&2
  exit 1
fi
ip netns exec "$client_ns" python3 -u tests/integration/policy_flow_probe.py client \
  10.250.2.2 18083 "$tmp/stream-client-ready" "$tmp/stream-received" "$tmp/stream-release" >/dev/null 2>&1 &
stream_client_pid=$!
for _ in $(seq 1 30); do
  [[ -e "$tmp/stream-client-ready" ]] && break
  sleep 0.1
done
if [[ ! -e "$tmp/stream-client-ready" ]]; then
  echo "established-flow probe did not become active" >&2
  exit 1
fi
cat >>"$tmp/allow.toml" <<EOF

[[policies]]
name = "deny-front-to-back-http"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18080]
action = "deny"

[[policies]]
name = "deny-front-to-back-stream"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18083]
action = "deny"
EOF
"$bin" --db "$db" apply "$tmp/allow.toml" >/dev/null
touch "$tmp/stream-release"
wait "$stream_client_pid"
stream_client_pid=""
if [[ -e "$tmp/stream-received" ]]; then
  echo "explicit deny allowed reply data on an already established TCP flow" >&2
  exit 1
fi
wait "$stream_server_pid" || true
stream_server_pid=""
if ip netns exec "$client_ns" curl -fsS --max-time 2 http://10.250.2.2:18080/ >/dev/null 2>&1; then
  echo "explicit deny did not override allow" >&2
  exit 1
fi
assert_policy_counter "deny-front-to-back-http"
assert_prometheus_policy_counter "deny-front-to-back-http"
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=""
kill "$other_server_pid" 2>/dev/null || true
wait "$other_server_pid" 2>/dev/null || true
other_server_pid=""

# Recreating the same endpoint name yields a different persistent ID and must
# not inherit the prior endpoint's explicit permission.
"$bin" --db "$db" endpoint delete "$network" client >/dev/null
"$bin" --db "$db" endpoint create "$network" front client >/dev/null
client_ns="$("$bin" --db "$db" endpoint namespace "$network" client)"
if ip netns exec "$client_ns" curl -fsS --max-time 2 http://10.250.2.2:18082/ >/dev/null 2>&1; then
  echo "replacement endpoint inherited the removed endpoint's policy" >&2
  exit 1
fi
kill "$probe_server_pid" 2>/dev/null || true
wait "$probe_server_pid" 2>/dev/null || true
probe_server_pid=""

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

[[policies]]
name = "front-to-back-stream-v6"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18083]
action = "allow"
EOF
"$bin" --db "$db" apply "$tmp/ipv6.toml" >/dev/null
"$bin" --db "$db" endpoint create "$network6" front client >/dev/null
"$bin" --db "$db" endpoint create "$network6" front other-client >/dev/null
"$bin" --db "$db" endpoint create "$network6" back server >/dev/null
"$bin" --db "$db" endpoint create "$network6" back other-server >/dev/null
client6_id="$("$bin" --db "$db" endpoint list --network "$network6" | python3 -c 'import json,sys; print(next(e["id"] for e in json.load(sys.stdin) if e["name"] == "client"))')"
server6_id="$("$bin" --db "$db" endpoint list --network "$network6" | python3 -c 'import json,sys; print(next(e["id"] for e in json.load(sys.stdin) if e["name"] == "server"))')"
python3 - "$tmp/ipv6.toml" "$client6_id" "$server6_id" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
text = text.replace(
    'source = "front"\ndestination = "back"',
    f'source = "front"\nsource_endpoint_id = "{sys.argv[2]}"\ndestination = "back"\ndestination_endpoint_id = "{sys.argv[3]}"',
    1,
)
path.write_text(text)
PY
"$bin" --db "$db" apply "$tmp/ipv6.toml" >/dev/null
client6_ns="$("$bin" --db "$db" endpoint namespace "$network6" client)"
other_client6_ns="$("$bin" --db "$db" endpoint namespace "$network6" other-client)"
server6_ns="$("$bin" --db "$db" endpoint namespace "$network6" server)"
other_server6_ns="$("$bin" --db "$db" endpoint namespace "$network6" other-server)"
ip netns exec "$server6_ns" python3 -u -m http.server 18081 --bind fd00:250:2::1 >/dev/null 2>&1 &
server6_pid=$!
server_pid="$server6_pid"
ip netns exec "$other_server6_ns" python3 -u -m http.server 18081 --bind fd00:250:2::2 >/dev/null 2>&1 &
other_server6_pid=$!
other_server_pid="$other_server6_pid"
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
if ip netns exec "$other_client6_ns" curl -gfsS --max-time 2 'http://[fd00:250:2::1]:18081/' >/dev/null 2>&1; then
  echo "IPv6 source endpoint policy admitted a different endpoint in the same subnet" >&2
  exit 1
fi
if ip netns exec "$client6_ns" curl -gfsS --max-time 2 'http://[fd00:250:2::2]:18081/' >/dev/null 2>&1; then
  echo "IPv6 destination endpoint policy admitted a different endpoint in the same subnet" >&2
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

ip netns exec "$server6_ns" python3 -u tests/integration/policy_flow_probe.py server \
  fd00:250:2::1 18083 "$tmp/stream-listening-v6" "$tmp/stream-release-v6" >/dev/null 2>&1 &
stream_server_pid=$!
for _ in $(seq 1 30); do
  [[ -e "$tmp/stream-listening-v6" ]] && break
  sleep 0.1
done
if [[ ! -e "$tmp/stream-listening-v6" ]]; then
  echo "IPv6 established-flow probe server did not start" >&2
  exit 1
fi
ip netns exec "$client6_ns" python3 -u tests/integration/policy_flow_probe.py client \
  fd00:250:2::1 18083 "$tmp/stream-client-ready-v6" "$tmp/stream-received-v6" \
  "$tmp/stream-release-v6" >/dev/null 2>&1 &
stream_client_pid=$!
for _ in $(seq 1 30); do
  [[ -e "$tmp/stream-client-ready-v6" ]] && break
  sleep 0.1
done
if [[ ! -e "$tmp/stream-client-ready-v6" ]]; then
  echo "IPv6 established-flow probe did not become active" >&2
  exit 1
fi
cat >>"$tmp/ipv6.toml" <<EOF

[[policies]]
name = "deny-front-to-back-http-v6"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18081]
action = "deny"

[[policies]]
name = "deny-front-to-back-stream-v6"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18083]
action = "deny"
EOF
"$bin" --db "$db" apply "$tmp/ipv6.toml" >/dev/null
touch "$tmp/stream-release-v6"
wait "$stream_client_pid"
stream_client_pid=""
if [[ -e "$tmp/stream-received-v6" ]]; then
  echo "explicit IPv6 deny allowed reply data on an already established TCP flow" >&2
  exit 1
fi
wait "$stream_server_pid" || true
stream_server_pid=""
if ip netns exec "$client6_ns" curl -gfsS --max-time 2 'http://[fd00:250:2::1]:18081/' >/dev/null 2>&1; then
  echo "explicit IPv6 deny did not override allow" >&2
  exit 1
fi

kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=""
"$bin" --db "$db" network delete "$network6" >/dev/null

echo "local namespace integration passed (IPv4/IPv6 TCP and ICMP allow, overlapping-network isolation, IPv4/IPv6 anti-spoofing, deny precedence and established-flow revocation, no default egress, process and signal cleanup)"
