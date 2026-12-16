#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this integration test as root (it creates Linux network namespaces)" >&2
  exit 2
fi

for command in docker curl python3 ip nft sysctl; do
  command -v "$command" >/dev/null || { echo "$command is required" >&2; exit 2; }
done

cli_bin="${1:-target/debug/vnet}"
helper_bin="${2:-target/debug/vnet-helper}"
agent_bin="${3:-target/debug/vnet-agent}"
restart_acceptance="${VNET_DOCKER_RESTART_ACCEPTANCE:-0}"
docker_command=(docker)
binaries=("$cli_bin" "$helper_bin")
run_agent=false
if [[ "$restart_acceptance" == 1 ]]; then
  if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ]] ||
     ! systemctl is-active --quiet docker.service; then
    echo "restart acceptance requires an active Docker service on a disposable GitHub Actions runner" >&2
    exit 2
  fi
  docker_command+=(--host unix:///var/run/docker.sock)
  if [[ "$("${docker_command[@]}" info --format '{{.LiveRestoreEnabled}}')" != true ]]; then
    echo "Docker live restore must be enabled for restart acceptance" >&2
    exit 2
  fi
fi
if [[ "$restart_acceptance" == 1 || $# -ge 3 ]]; then
  binaries+=("$agent_bin")
  run_agent=true
fi
for binary in "${binaries[@]}"; do
  if [[ ! -x "$binary" ]]; then
    echo "missing executable: $binary" >&2
    exit 2
  fi
done

suffix="$$"
vnet_network="dockeraccept${suffix}"
docker_network="vnet-accept${suffix}"
driver="vnet-accept${suffix}"
server="vnet-accept-server-${suffix}"
client="vnet-accept-client-${suffix}"
plugin_socket="/run/docker/plugins/${driver}.sock"
helper_socket="/run/vnet-helper/${driver}.sock"
for socket in "$plugin_socket" "$helper_socket"; do
  if [[ -e "$socket" || -L "$socket" ]]; then
    echo "test socket path already exists: $socket" >&2
    exit 2
  fi
done
if "${docker_command[@]}" network inspect "$docker_network" >/dev/null 2>&1 ||
   "${docker_command[@]}" container inspect "$server" >/dev/null 2>&1 ||
   "${docker_command[@]}" container inspect "$client" >/dev/null 2>&1; then
  echo "a test container or network name already exists" >&2
  exit 2
fi

host_ipv4_forward=$(sysctl -n net.ipv4.ip_forward)
host_ipv6_forward=$(sysctl -n net.ipv6.conf.all.forwarding)
host_firewall_snapshot() {
  # Docker Engine recreates its DOCKER* chains and jump/goto references across
  # restart. Normalize those mutations, counters, and volatile handles only;
  # retain other shared-chain expressions so unrelated host changes still fail.
  nft --json --stateless list ruleset | python3 -c '
import json
import re
import sys

docker_chain = re.compile(r"^DOCKER(?:$|[-_])")
source = json.load(sys.stdin)
tables = []
chains = []
rules = {}
other = []

def strip_handles(value):
    if isinstance(value, dict):
        return {key: strip_handles(item) for key, item in value.items() if key != "handle"}
    if isinstance(value, list):
        return [strip_handles(item) for item in value]
    return value

for entry in source.get("nftables", []):
    for kind, value in entry.items():
        if kind == "metainfo":
            continue
        value = strip_handles(value)
        if kind == "table":
            tables.append(value)
        elif kind == "chain":
            if not docker_chain.match(value.get("name", "")):
                chains.append(value)
        elif kind == "rule":
            if docker_chain.match(value.get("chain", "")):
                continue
            expressions = value.get("expr", [])
            value["expr"] = [
                expression for expression in expressions
                if "counter" not in expression
                if not any(
                    key in expression and docker_chain.match(expression[key].get("target", ""))
                    for key in ("jump", "goto")
                    if isinstance(expression.get(key), dict)
                )
            ]
            if not value["expr"]:
                continue
            key = (value.get("family", ""), value.get("table", ""), value.get("chain", ""))
            rules.setdefault(key, []).append(value)
        else:
            other.append({kind: value})

normalized = {
    "tables": sorted(tables, key=lambda item: (item.get("family", ""), item.get("name", ""))),
    "chains": sorted(chains, key=lambda item: (item.get("family", ""), item.get("table", ""), item.get("name", ""))),
    "rules": [
        {"family": family, "table": table, "chain": chain, "rules": values}
        for (family, table, chain), values in sorted(rules.items())
    ],
    "other": sorted(other, key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"))),
}
json.dump(normalized, sys.stdout, sort_keys=True, indent=2)
print()
'
}
host_filter_before=$(host_firewall_snapshot)
router_names() {
  ip netns list | awk '$1 ~ /^vnet-r-/ { print $1 }' | sort
}
routers_before=$(router_names)

tmp="$(mktemp -d "/var/lib/vnet-docker-accept.${suffix}.XXXXXX")"
fixture_label_key=org.k18labs.vnet.acceptance
fixture_label_value="${tmp##*/}"
fixture_label="$fixture_label_key=$fixture_label_value"
db="$tmp/vnet.db"
decision_audit_db="$tmp/decisions.db"
config="$tmp/network.toml"
helper_pid=
agent_pid=
network_removed=false
cli=("$cli_bin" --db "$db" --publication-lock-gid 0 --helper-socket "$helper_socket")

stop_helper() {
  if [[ -n "$helper_pid" ]]; then
    kill "$helper_pid" 2>/dev/null || true
    wait "$helper_pid" 2>/dev/null || true
    helper_pid=
  fi
}

remove_fixture_object() {
  local kind="$1" object_id="$2" label_template label
  case "$kind" in
    container) label_template="{{index .Config.Labels \"$fixture_label_key\"}}" ;;
    network) label_template="{{index .Labels \"$fixture_label_key\"}}" ;;
    *) return 1 ;;
  esac
  if ! label=$("${docker_command[@]}" "$kind" inspect --format "$label_template" "$object_id"); then
    echo "could not inspect Docker $kind $object_id before removal" >&2
    return 1
  fi
  if [[ "$label" != "$fixture_label_value" ]]; then
    echo "refusing to remove Docker $kind $object_id without the fixture label" >&2
    return 1
  fi
  if [[ "$kind" == container ]]; then
    "${docker_command[@]}" container rm -f "$object_id" >/dev/null
  else
    "${docker_command[@]}" network rm "$object_id" >/dev/null
  fi
}

remove_remaining_fixture_objects() {
  local result=0 kind object_ids object_id
  for kind in container network; do
    local options=(--quiet --no-trunc --filter "label=$fixture_label")
    [[ "$kind" != container ]] || options+=(--all)
    if ! object_ids=$("${docker_command[@]}" "$kind" ls "${options[@]}"); then
      echo "could not list Docker ${kind}s with fixture label $fixture_label" >&2
      result=1
      continue
    fi
    while IFS= read -r object_id; do
      if [[ -n "$object_id" ]] && ! remove_fixture_object "$kind" "$object_id"; then
        echo "could not remove fixture Docker $kind $object_id" >&2
        result=1
      fi
    done <<<"$object_ids"
  done
  return "$result"
}

cleanup() {
  local result=$?
  trap - EXIT
  set +e
  if ! $network_removed; then
    if ! remove_remaining_fixture_objects >>"$tmp/cleanup.log" 2>&1; then
      result=1
    fi
    if [[ -f "$db" ]] && ! "${cli[@]}" network delete "$vnet_network" >>"$tmp/cleanup.log" 2>&1; then
      result=1
    fi
  fi
  if [[ -n "$agent_pid" ]]; then
    kill "$agent_pid" 2>/dev/null
    wait "$agent_pid" 2>/dev/null
  fi
  stop_helper
  rm -f -- "$plugin_socket" "$helper_socket"
  ipv4_forward_after=$(sysctl -n net.ipv4.ip_forward)
  ipv6_forward_after=$(sysctl -n net.ipv6.conf.all.forwarding)
  host_filter_after=$(host_firewall_snapshot)
  if [[ "$ipv4_forward_after" != "$host_ipv4_forward" ||
        "$ipv6_forward_after" != "$host_ipv6_forward" ]]; then
    echo "host forwarding sysctls changed during Docker acceptance" >&2
    printf 'IPv4 forwarding: before=%s after=%s\n' "$host_ipv4_forward" "$ipv4_forward_after" >&2
    printf 'IPv6 forwarding: before=%s after=%s\n' "$host_ipv6_forward" "$ipv6_forward_after" >&2
    result=1
  fi
  if [[ "$host_filter_after" != "$host_filter_before" ]]; then
    echo "host nftables rules changed outside the normalized Docker restart rules" >&2
    diff -u <(printf '%s\n' "$host_filter_before") \
      <(printf '%s\n' "$host_filter_after") >&2 || true
    result=1
  fi
  if (( result == 0 )); then
    rm -rf -- "$tmp"
  else
    for log in "$tmp"/*.log; do
      [[ -f "$log" ]] && tail -n 70 "$log" >&2
    done
    if [[ "$restart_acceptance" == 1 ]]; then
      journalctl -u docker.service --no-pager -n 70 >&2
    fi
    echo "Docker acceptance diagnostics retained in $tmp" >&2
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

chown root:root "$tmp"
chmod 2770 "$tmp"
[[ -d /run/vnet-helper ]] || install -d -o root -g root -m 0750 /run/vnet-helper
[[ -d /run/docker/plugins ]] || install -d -o root -g root -m 0700 /run/docker/plugins

cat >"$config" <<EOF
schema_version = 1

[network]
name = "$vnet_network"
cidr = "10.231.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "apps"
cidr = "10.231.1.0/24"

[[policies]]
name = "apps-http"
source = "apps"
destination = "apps"
protocol = "tcp"
ports = [8080]
action = "allow"

[dns]
enabled = true
domain = "test.vnet.internal"
EOF

"${cli[@]}" apply "$config" >/dev/null
routers_after=$(router_names)
router=$(comm -13 <(printf '%s\n' "$routers_before" | sed '/^$/d') \
  <(printf '%s\n' "$routers_after" | sed '/^$/d'))
if [[ -z "$router" || "$router" == *$'\n'* ]]; then
  echo "expected one new vNET router namespace, found: $router" >&2
  exit 1
fi

start_helper() {
  "$helper_bin" --database "$db" --socket "$helper_socket" \
    --docker-socket "$plugin_socket" --socket-gid 0 --allow-uid 0 >>"$tmp/helper.log" 2>&1 &
  helper_pid=$!
  for _ in $(seq 1 60); do
    if [[ -S "$helper_socket" ]] && curl -fsS --max-time 1 --unix-socket "$plugin_socket" \
      -X POST http://localhost/Plugin.Activate >/dev/null 2>&1; then
      return
    fi
    kill -0 "$helper_pid" 2>/dev/null || break
    sleep 0.1
  done
  echo "Docker plugin socket did not become ready" >&2
  return 1
}

if $run_agent; then
  # Continuous DNS belongs to the local agent so helper downtime does not
  # depend on a new Docker attachment to rebuild the private registry.
  "$agent_bin" --db "$db" --interval-ms 500 --decision-audit-db "$decision_audit_db" \
    --decision-audit-group 11 >"$tmp/agent.log" 2>&1 &
  agent_pid=$!
  for _ in $(seq 1 60); do
    if ip netns exec "$router" ss -H -lntp 'sport = :53' | grep -F "pid=$agent_pid," >/dev/null; then
      break
    fi
    kill -0 "$agent_pid" 2>/dev/null || break
    sleep 0.1
  done
  if ! ip netns exec "$router" ss -H -lntp 'sport = :53' | grep -F "pid=$agent_pid," >/dev/null; then
    echo "the local vNET agent did not acquire the router DNS listener" >&2
    exit 1
  fi
fi

wait_for_capture_rules() {
  if ! $run_agent; then
    return
  fi
  local generation rules
  generation=$(python3 - "$db" "$vnet_network" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    row = db.execute("SELECT revision FROM networks WHERE name=?", (sys.argv[2],)).fetchone()
assert row is not None
print(row[0])
PY
)
  for _ in $(seq 1 60); do
    rules=$(ip netns exec "$router" nft -s list chain inet vnet forward 2>/dev/null || true)
    if awk -v generation="$generation" '
      / log / {
        seen = 1
        if ($0 !~ (" log prefix \"v[12]:" generation ":") || $0 !~ / group 11([[:space:]]|$)/) bad = 1
      }
      END { exit !(seen && !bad) }
    ' <<<"$rules"; then
      return
    fi
    kill -0 "$agent_pid" 2>/dev/null || break
    sleep 0.1
  done
  cat "$tmp/agent.log" >&2
  "$cli_bin" --db "$db" status >&2 || true
  python3 - "$db" <<'PY' >&2 || true
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    print("local reconciliation status:", db.execute(
        "SELECT network,desired_revision,applied_revision,status,error FROM reconciliation_status"
    ).fetchall())
PY
  echo "agent did not restore decision-capture rules for helper-applied generation $generation" >&2
  printf '%s\n' "$rules" >&2
  return 1
}

wait_for_capture_rules

start_helper

network_id=$("${docker_command[@]}" network create \
  --label "$fixture_label" \
  --driver "$driver" \
  --ipam-driver "$driver" \
  --opt "vnet.network=$vnet_network" \
  --opt vnet.subnet=apps \
  --ipam-opt "vnet.network=$vnet_network" \
  --ipam-opt vnet.subnet=apps \
  --subnet 10.231.1.0/24 "$docker_network")

container_options=(--label "$fixture_label" --restart unless-stopped --network "$network_id" --dns 192.0.2.53)
server_id=$("${docker_command[@]}" run -d --name "$server" "${container_options[@]}" busybox:1.37 sh -ec '
  mkdir -p /www
  printf "ok\n" >/www/index.html
  httpd -f -p 8081 -h /www &
  exec httpd -f -p 8080 -h /www
')
wait_for_capture_rules
client_id=$("${docker_command[@]}" run -d --name "$client" "${container_options[@]}" busybox:1.37 sleep infinity)
wait_for_capture_rules

endpoint_id="$("${docker_command[@]}" inspect --format '{{range .NetworkSettings.Networks}}{{.EndpointID}}{{end}}' "$server")"
server_ip="$("${docker_command[@]}" inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server")"
client_ip="$("${docker_command[@]}" inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$client")"
oper_info="$(curl --fail --silent --show-error \
  --unix-socket "$plugin_socket" \
  -H 'Content-Type: application/json' \
  --data "{\"NetworkID\":\"$network_id\",\"EndpointID\":\"$endpoint_id\"}" \
  http://localhost/NetworkDriver.EndpointOperInfo)"
dns_name="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["Value"]["DNSName"])' <<<"$oper_info")"
dns_server="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["Value"]["DNS"])' <<<"$oper_info")"
if [[ "$dns_server" != 192.0.2.53 || "$dns_name" != *.test.vnet.internal. ]]; then
  echo "unexpected Docker endpoint DNS metadata: $oper_info" >&2
  exit 1
fi

snapshot() {
  local current_network_id
  current_network_id=$("${docker_command[@]}" network inspect --format '{{.Id}}' "$docker_network")
  if [[ "$current_network_id" != "$network_id" ]]; then
    echo "Docker network identity changed: $network_id -> $current_network_id" >&2
    return 1
  fi
  "${docker_command[@]}" inspect "$server" "$client" >"$tmp/containers.json"
  python3 - "$db" "$tmp/containers.json" "$docker_network" "$network_id" "$vnet_network" <<'PY'
import json
from pathlib import Path
import sqlite3
import sys

db, container_file, docker_network, network_id, vnet_network = sys.argv[1:]
containers = json.loads(Path(container_file).read_text())
attachments = {}
for container in containers:
    net = container["NetworkSettings"]["Networks"][docker_network]
    assert container["State"]["Running"] and container["State"]["Pid"] > 0, container["Name"]
    assert net["NetworkID"] == network_id and net["IPPrefixLen"] == 32, net
    assert net["EndpointID"] and net["IPAddress"] and net["MacAddress"], net
    attachments[net["EndpointID"]] = [
        net["IPAddress"], net["MacAddress"].lower(), container["Id"], container["State"]["Pid"]
    ]
assert len(attachments) == 2, attachments
with sqlite3.connect(Path(db).as_uri() + "?mode=ro", uri=True) as conn:
    mappings = conn.execute(
        "SELECT docker_network_id, network, subnet, pool_id FROM docker_network_mappings"
    ).fetchall()
    assert len(mappings) == 1, mappings
    mapped_id, network, subnet, mapped_pool = mappings[0]
    assert (mapped_id, network, subnet) == (network_id, vnet_network, "apps"), mappings
    pools = conn.execute("SELECT pool_id, network, subnet, family FROM docker_ipam_pools").fetchall()
    assert len(pools) == 1, pools
    pool_id, pool_network, pool_subnet, family = pools[0]
    assert pool_id and (pool_network, pool_subnet, family) == (network, subnet, 4), pools
    # Docker's CreateNetwork callback lacks the IPAM pool token. Confirm
    # the association through the bound leases even when this column is null.
    assert mapped_pool in (None, pool_id), mappings
    endpoints = conn.execute(
        """SELECT d.docker_endpoint_id, d.endpoint_id, e.address, e.attachment,
                  l.pool_id, l.endpoint_mac, l.release_requested
           FROM docker_endpoint_mappings d JOIN endpoints e ON e.id=d.endpoint_id
           JOIN docker_address_leases l ON l.endpoint_id=e.id AND l.address=e.address
           WHERE d.docker_network_id=? AND e.network=? AND e.subnet=?
             AND l.network=e.network AND l.subnet=e.subnet
           ORDER BY d.docker_endpoint_id""", (network_id, network, subnet)
    ).fetchall()
    assert {row[0] for row in endpoints} == attachments.keys(), endpoints
    for docker_id, endpoint_id, address, attachment, pool, mac, release in endpoints:
        assert endpoint_id and [address, mac] == attachments[docker_id][:2], (docker_id, address, mac)
        assert (attachment, pool, release) == ("docker", pool_id, 0), endpoints
    for table in ("docker_endpoint_mappings", "docker_address_leases", "endpoints"):
        assert conn.execute(f"SELECT count(*) FROM {table}").fetchone() == (2,), table
print(json.dumps([network_id, attachments, mappings, pools, endpoints], sort_keys=True))
PY
}

probe_traffic() {
  for _ in $(seq 1 15); do
    if [[ "$("${docker_command[@]}" exec "$server" wget -T 1 -qO- "http://$server_ip:8081/" 2>/dev/null)" == ok ]]; then
      break
    fi
    sleep 0.2
  done
  if [[ "$("${docker_command[@]}" exec "$server" wget -T 2 -qO- "http://$server_ip:8081/")" != ok ]]; then
    echo "server does not answer locally on the denied TCP/8081 port" >&2
    return 1
  fi

  "${docker_command[@]}" exec "$client" sh -ec '
    answer="$(nslookup "$1" "$2")"
    printf "%s\n" "$answer" | awk -v address="$3" "\$1 == \"Address:\" && \$2 == address { found = 1 } END { exit !found }"
    route="$(ip -4 route show default)"
    printf "%s\n" "$route" | awk "\$1 == \"default\" && \$2 == \"via\" && \$3 == \"10.231.1.1\" { found = 1 } END { exit !found }"
    for _ in 1 2 3 4 5; do
      if test "$(wget -T 2 -qO- "http://$3:8080/")" = ok; then
        break
      fi
      sleep 0.2
    done
    test "$(wget -T 2 -qO- "http://$3:8080/")" = ok
    if wget -T 2 -qO- "http://$3:8081/" >/dev/null 2>&1; then
      echo "default-deny policy allowed TCP/8081" >&2
      exit 1
    fi
  ' sh "$dns_name" "$dns_server" "$server_ip"

  if $run_agent; then
    python3 - "$cli_bin" "$db" "$decision_audit_db" "$vnet_network" <<'PY'
import json, sqlite3, subprocess, sys, time
vnet, database, audit_database, network = sys.argv[1:]
with sqlite3.connect(database) as db:
    generation = db.execute("SELECT revision FROM networks WHERE name=?", (network,)).fetchone()[0]
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    output = subprocess.check_output([
        vnet, "--db", database, "--decision-audit-db", audit_database,
        "decision-audit", "events", "--limit", "100",
    ], text=True)
    events = json.loads(output)["events"]
    if any(event["network_id"] == network
           and event["applied_revision"] == generation
           and event["verdict"].lower() in ("allow", "deny")
           for event in events):
        break
    time.sleep(.1)
else:
    raise AssertionError(f"no post-helper policy decision was stored at generation {generation}")
PY
  fi
}

snapshot >"$tmp/before.json"
probe_traffic
if [[ "$restart_acceptance" == 1 ]]; then
  stop_helper
  start_helper
  snapshot >"$tmp/after-helper.json"
  diff -u "$tmp/before.json" "$tmp/after-helper.json"
  probe_traffic
  echo "Helper restart preserved Docker network, endpoint, and IPAM state"

  old_invocation=$(systemctl show --property=InvocationID --value docker.service)
  systemctl restart docker.service
  new_invocation=$(systemctl show --property=InvocationID --value docker.service)
  if [[ -z "$new_invocation" || "$new_invocation" == "$old_invocation" ]]; then
    echo "Docker service did not restart" >&2
    exit 1
  fi
  for _ in $(seq 1 60); do
    if timeout 2 "${docker_command[@]}" info >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  timeout 5 "${docker_command[@]}" info --format 'Docker Engine {{.ServerVersion}}, live restore {{.LiveRestoreEnabled}}'
  snapshot >"$tmp/after-docker.json"
  diff -u "$tmp/before.json" "$tmp/after-docker.json"
  probe_traffic
  wait_for_capture_rules
  echo "Docker Engine restart preserved running containers, endpoint and IPAM state, DNS, and policy"
fi

remove_fixture_object container "$client_id"
remove_fixture_object container "$server_id"
remove_fixture_object network "$network_id"
python3 - "$db" <<'PY'
from pathlib import Path
import sqlite3
import sys

with sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True) as conn:
    for table in ("docker_network_mappings", "docker_endpoint_mappings", "docker_ipam_pools",
                  "docker_address_leases", "endpoints", "removed_endpoints"):
        assert conn.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,), f"stale rows in {table}"
PY
python3 - "$db" "$vnet_network" <<'PY'
from pathlib import Path
import sqlite3
import sys

database, network = sys.argv[1:]
with sqlite3.connect(Path(database).as_uri() + "?mode=ro", uri=True) as conn:
    present = conn.execute("SELECT name,revision FROM networks WHERE name=?", (network,)).fetchall()
    removed = conn.execute("SELECT name,revision FROM removed_networks WHERE name=?", (network,)).fetchall()
    recent = conn.execute(
        "SELECT operation,target,outcome,revision FROM audit_events "
        "WHERE target=? OR target LIKE ? ORDER BY id DESC LIMIT 10",
        (network, f"{network}/%"),
    ).fetchall()
print(f"after Docker network removal: present={present!r} removed={removed!r} audit={recent!r}")
assert len(present) == 1 and not removed, "Docker plugin removal unexpectedly changed vNET network lifecycle"
PY
reused_ip=$("${cli[@]}" endpoint create "$vnet_network" apps reused | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["address"])')
if [[ "$reused_ip" != "$server_ip" && "$reused_ip" != "$client_ip" ]]; then
  echo "native endpoint did not reuse a released Docker address: $reused_ip" >&2
  exit 1
fi
"${cli[@]}" endpoint delete "$vnet_network" reused >/dev/null
"${cli[@]}" network delete "$vnet_network" >/dev/null
if [[ -e "/run/netns/$router" ]]; then
  echo "vNET router namespace survived network deletion: $router" >&2
  exit 1
fi
network_removed=true

echo "Docker network, endpoint policy, private DNS, and IPAM teardown acceptance passed"
