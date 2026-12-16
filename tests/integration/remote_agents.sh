#!/usr/bin/env bash
# Same-kernel two-host emulation. Router, workload, and host mount views are
# isolated; WireGuard sockets share the host kernel's root underlay. This does
# not satisfy physical multi-host acceptance.
set -euo pipefail

[[ "$(id -u)" == 0 ]] || { echo "run as root; this creates network and mount namespaces" >&2; exit 2; }
if [[ "${VNET_REMOTE_NS_REEXEC:-}" != 1 ]]; then
  command -v unshare >/dev/null || { echo "missing prerequisite: unshare" >&2; exit 2; }
  unshare --mount --propagation private env VNET_REMOTE_NS_REEXEC=1 bash "$0" "$@"
  exit $?
fi

for cmd in ip nsenter mount curl openssl python3 ping wg nft conntrack date sha256sum; do
  command -v "$cmd" >/dev/null || { echo "missing prerequisite: $cmd" >&2; exit 2; }
done
probe="$(mktemp -d)"
mkdir "$probe/overlay" "$probe/target"
printf 'parent\n' >"$probe/target/check"
if ! unshare --mount --propagation private bash -c 'mount --bind "$1/overlay" "$1/target" && printf child >"$1/target/check"' _ "$probe"; then
  rm -rf "$probe"
  echo "unshare -m/private bind mount probe failed" >&2
  exit 2
fi
if [[ "$(cat "$probe/target/check")" != parent ]]; then
  rm -rf "$probe"
  echo "mount changes leaked outside the private mount namespace" >&2
  exit 2
fi
rm -rf "$probe"
ip netns help >/dev/null 2>&1 || true
target_dir="${VNET_TARGET_DIR:-target}"
target_bin_dir="$target_dir/debug"
[[ "$target_bin_dir" == /* ]] || target_bin_dir="${PWD}/${target_bin_dir}"
for exe in "$target_bin_dir"/vnetd "$target_bin_dir"/vnet-agent; do
  [[ -x "$exe" ]] || { echo "missing $exe (build vnetd and vnet-agent first)" >&2; exit 2; }
done

echo "Running same-kernel two-host emulation with isolated router views; this does not satisfy physical multi-host acceptance."
mount --make-rprivate /
umask 077
tmp="$(mktemp -d)"
tag="vra$$"
bridge="br${tag:0:10}"
host_a="a${tag:0:10}"
host_b="b${tag:0:10}"
worker_a=""
worker_b=""
daemon_pid=""
agent_a=""
agent_b=""
traffic_pid=""
http_pid_a=""
http_pid_b=""
observer_pid=""
tunnel_loss_table=""
start_tunnel_loss() {
  local table="vnet_test_tloss_${tag}_${tmp##*.}"
  nft -f - <<EOF || return 1
create table inet $table
add chain inet $table output { type filter hook output priority -10; policy accept; }
add rule inet $table output udp dport 51821 drop
EOF
  tunnel_loss_table="$table"
}
stop_tunnel_loss() {
  if [[ -n "$tunnel_loss_table" ]]; then
    nft delete table inet "$tunnel_loss_table" || return 1
    tunnel_loss_table=""
  fi
}
cleanup() {
  local result=$?
  set +e
  stop_tunnel_loss 2>/dev/null
  if (( result != 0 )); then
    for log in "$tmp"/{vnetd,agent-a,agent-b,http-a,http-b,restart-monitor-error}.log; do
      if [[ -f "$log" ]]; then echo "--- $log ---" >&2; tail -n 100 "$log" >&2; fi
    done
    for worker in "$worker_a" "$worker_b"; do
      if [[ -n "$worker" ]]; then
        echo "--- namespace diagnostics for worker $worker ---" >&2
        nsenter -t "$worker" -m -- ip netns list >&2
        while read -r namespace _; do
          [[ "$namespace" == vnet-r-* ]] || continue
          nsenter -t "$worker" -m -- ip netns exec "$namespace" ip -br addr >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" ip route >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" wg show >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" nft list table inet vnet_lease >&2
        done < <(nsenter -t "$worker" -m -- ip netns list)
      fi
    done
    echo "Preserving failed run data in $tmp" >&2
  fi
  for p in "$traffic_pid" "$http_pid_a" "$http_pid_b" "$observer_pid" "$agent_a" "$agent_b" "$daemon_pid" "$worker_a" "$worker_b"; do
    [[ -n "$p" ]] && kill "$p" 2>/dev/null
  done
  for p in "$traffic_pid" "$http_pid_a" "$http_pid_b" "$observer_pid" "$agent_a" "$agent_b" "$daemon_pid" "$worker_a" "$worker_b"; do
    [[ -n "$p" ]] && wait "$p" 2>/dev/null
  done
  ip netns del "$host_a" 2>/dev/null
  ip netns del "$host_b" 2>/dev/null
  ip link del "$bridge" 2>/dev/null
  (( result == 0 )) && rm -rf "$tmp"
}
trap cleanup EXIT

mkdir -p "$tmp"/{host-a,host-b,run-a,run-b,netns-a,netns-b,vnet-a,vnet-b,dns-a,dns-b,etc-a,etc-b,routers-a,routers-b,legacy-vnet-a,legacy-vnet-b}
ip link add "$bridge" type bridge
ip addr add 198.18.77.254/24 dev "$bridge"
ip addr add 198.18.77.1/32 dev "$bridge"
ip addr add 198.18.77.2/32 dev "$bridge"
ip link set "$bridge" up
ip netns add "$host_a"; ip netns add "$host_b"
ip link add "va${tag:0:8}" type veth peer name "vha${tag:0:8}"
ip link set "vha${tag:0:8}" netns "$host_a"
ip link set "va${tag:0:8}" master "$bridge"; ip link set "va${tag:0:8}" up
ip -n "$host_a" link set "lo" up
ip -n "$host_a" link set "vha${tag:0:8}" name underlay
ip -n "$host_a" addr add 198.18.77.11/24 dev underlay; ip -n "$host_a" link set underlay up
ip link add "vb${tag:0:8}" type veth peer name "vhb${tag:0:8}"
ip link set "vhb${tag:0:8}" netns "$host_b"
ip link set "vb${tag:0:8}" master "$bridge"; ip link set "vb${tag:0:8}" up
ip -n "$host_b" link set lo up
ip -n "$host_b" link set "vhb${tag:0:8}" name underlay
ip -n "$host_b" addr add 198.18.77.12/24 dev underlay; ip -n "$host_b" link set underlay up

# A worker holds each host's network namespace and a private mount namespace.
start_worker() {
  local ns="$1" name="$2" pidfile="$3" runtime="$4"
  ip netns exec "$ns" unshare --mount --propagation private bash -c '
    set -eu; mount --make-rprivate /
    for spec in "/run/netns:$1/netns" "/run/vnet-writers:$1/vnet" "/run/vnet-overlay-owners:$1/vnet" "/run/vnet-dns-control:$1/dns" "/etc/netns:$1/etc" "/var/lib/vnet-agent:$1/routers" "/var/lib/vnet:$1/legacy-vnet"; do
      dest=${spec%%:*}; src=${spec#*:}; mkdir -p "$dest" "$src"; mount --bind "$src" "$dest"
    done
    echo $$ >"$2"; exec sleep infinity
  ' _ "$runtime" "$pidfile" >"$pidfile.log" 2>&1 &
  local p=$!
  for _ in $(seq 1 100); do [[ -s "$pidfile" ]] && { cat "$pidfile"; return; }; sleep .05; done
  echo "host namespace worker failed to start" >&2; return 1
}
worker_a="$(start_worker "$host_a" a "$tmp/worker-a.pid" "$tmp/run-a")"
worker_b="$(start_worker "$host_b" b "$tmp/worker-b.pid" "$tmp/run-b")"

make_cert() {
  local name="$1" eku="$2" san="$3"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$tmp/$name.key" -out "$tmp/$name.csr" -subj "/CN=$name" >/dev/null 2>&1
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%s\n%s\n' "$eku" "$san" >"$tmp/$name.ext"
  openssl x509 -req -in "$tmp/$name.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -out "$tmp/$name.crt" -days 2 -sha256 -extfile "$tmp/$name.ext" >/dev/null 2>&1
  chmod 600 "$tmp/$name.key"
}
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/ca.key" -out "$tmp/ca.crt" -days 2 -sha256 -subj /CN=vnet-test-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1
chmod 600 "$tmp/ca.key"
make_cert server serverAuth 'subjectAltName=IP:198.18.77.254'
make_cert admin clientAuth ''
make_cert node-a clientAuth ''
make_cert node-b clientAuth ''
make_cert stranger clientAuth ''
wg genkey >"$tmp/a.wg.key"; wg pubkey <"$tmp/a.wg.key" >"$tmp/a.wg.pub"
wg genkey >"$tmp/b.wg.key"; wg pubkey <"$tmp/b.wg.key" >"$tmp/b.wg.pub"
chmod 600 "$tmp"/*.wg.key
token="0123456789abcdef0123456789abcdef"; printf '%s\n' "$token" >"$tmp/token"; chmod 600 "$tmp/token"

nsrun() { nsenter -t "$1" -m -n -- "${@:2}"; }
daemon_args=(--db "$tmp/control.db" --identity-db "$tmp/identity.db" --listen 198.18.77.254:18787 --tls-cert "$tmp/server.crt" --tls-key "$tmp/server.key" --client-ca "$tmp/ca.crt" --api-token-file "$tmp/token" --agent-controller-id emulated --agent-lease-seconds 12)
admin=(curl -sS --cacert "$tmp/ca.crt" --cert "$tmp/admin.crt" --key "$tmp/admin.key" -H "Authorization: Bearer $token")
start_daemon() {
  "${target_bin_dir}/vnetd" "${daemon_args[@]}" >"$tmp/vnetd.log" 2>&1 & daemon_pid=$!
  for _ in $(seq 1 100); do "${admin[@]}" https://198.18.77.254:18787/healthz >/dev/null 2>&1 && break; sleep .1; done
  "${admin[@]}" -fsS https://198.18.77.254:18787/healthz >/dev/null
}
start_daemon

net="remote${$}"
cat >"$tmp/network.json" <<EOF
{"network":{"name":"$net","cidr":"10.88.0.0/16","default_policy":"deny","encryption":"wireguard"},"subnets":[{"name":"workloads","cidr":"10.88.1.0/24"}],"policies":[{"name":"allow-http","source":"workloads","destination":"workloads","protocol":"tcp","ports":[18080],"action":"allow"},{"name":"allow-ping","source":"workloads","destination":"workloads","protocol":"icmp","action":"allow"}]}
EOF
headers="$tmp/headers"
"${admin[@]}" -D "$headers" -o /dev/null -H 'Content-Type: application/json' -d @"$tmp/network.json" "https://198.18.77.254:18787/v1/networks"
rev="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$headers" | tail -1)"
create_endpoint() {
  local name="$1" out="$2"
  "${admin[@]}" -fsS -D "$tmp/$name.h" -H "If-Match: $rev" -H 'Content-Type: application/json' -d "{\"subnet\":\"workloads\",\"name\":\"$name\"}" "https://198.18.77.254:18787/v1/networks/$net/endpoints" >"$out"
  rev="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/$name.h" | tail -1)"
}
create_endpoint host-a "$tmp/ep-a.json"; create_endpoint host-b "$tmp/ep-b.json"
addr_a="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/ep-a.json")"
addr_b="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/ep-b.json")"
id_a="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/ep-a.json")"
id_b="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/ep-b.json")"

enroll() {
  local node="$1" pub="$2" prefix="$3"
  local issue token_value
  issue="$("${admin[@]}" -fsS -H 'Content-Type: application/json' -d "{\"network\":\"$net\",\"identity\":\"$node\",\"prefixes\":[\"$prefix/32\"],\"expiresInSeconds\":300}" https://198.18.77.254:18787/v1/identity/enrollments)"
  token_value="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])' <<<"$issue")"
  "${admin[@]}" -fsS -H 'Content-Type: application/json' -d "{\"token\":\"$token_value\",\"tunnelPublicKey\":\"$pub\"}" https://198.18.77.254:18787/v1/identity/enroll >/dev/null
}
enroll node-a "$(cat "$tmp/a.wg.pub")" "$addr_a"; enroll node-b "$(cat "$tmp/b.wg.pub")" "$addr_b"
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' -d '{"network":"'"$net"'","endpoint":"198.18.77.1:51820"}' https://198.18.77.254:18787/v1/identity/nodes/node-a/endpoint >/dev/null
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' -d '{"network":"'"$net"'","endpoint":"198.18.77.2:51821"}' https://198.18.77.254:18787/v1/identity/nodes/node-b/endpoint >/dev/null
for node in a b; do
  fp="$(openssl x509 -in "$tmp/node-$node.crt" -outform DER | sha256sum | cut -d' ' -f1)"
  "${admin[@]}" -fsS -H 'Content-Type: application/json' -d "{\"network\":\"$net\",\"identity\":\"node-$node\",\"fingerprint\":\"$fp\"}" https://198.18.77.254:18787/v1/identity/agent-credentials >/dev/null
done
for node in a b; do
  epvar="id_$node"; endpoint_id="${!epvar}"
  "${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' -d "{\"endpointIds\":[\"$endpoint_id\"]}" "https://198.18.77.254:18787/v1/identity/networks/$net/nodes/node-$node/endpoints" >/dev/null
done

python3 - "$tmp/network.json" "$id_a" "$id_b" <<'PY'
import json,sys
p=sys.argv[1]; x=json.load(open(p)); x['policies'][0]['source_endpoint_id']=sys.argv[2]; x['policies'][0]['destination_endpoint_id']=sys.argv[3]; json.dump(x,open(p,'w'))
PY
"${admin[@]}" -fsS -D "$headers" -o /dev/null -H "If-Match: $rev" -H 'Content-Type: application/json' -d @"$tmp/network.json" "https://198.18.77.254:18787/v1/networks"
rev="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$headers" | tail -1)"


start_agent() {
  local node="$1" worker="$2" key="$3" tunnel="$4" port="$5" pidvar="$6"
  local args=(--interval-ms 1500 --remote-controller-url https://198.18.77.254:18787 --remote-controller-id emulated --remote-node "node-$node" --remote-network "$net" --remote-ca-certificate "$tmp/ca.crt" --remote-client-certificate "$tmp/node-$node.crt" --remote-client-private-key "$tmp/node-$node.key" --remote-wireguard-private-key "$key" --remote-tunnel-address "$tunnel/32" --remote-listen-port "$port" --remote-accepted-state "$tmp/$node.accepted" --remote-max-lease-seconds 12)
  if [[ "$node" == b ]]; then
    args+=(--decision-audit-db "$tmp/decision-b.db" --decision-audit-group 17 --decision-audit-export)
  fi
  # Keep the agent in the root network namespace as required by WireGuard,
  # while giving each emulated host its own mount view of router state.
  nsenter -t "$worker" -m -- "${target_bin_dir}/vnet-agent" \
    "${args[@]}" >"$tmp/agent-$node.log" 2>&1 &
  printf -v "$pidvar" '%s' "$!"
}
start_agent a "$worker_a" "$tmp/a.wg.key" 172.31.0.1 51820 agent_a
status_json() { "${admin[@]}" -fsS --max-time 2 "https://198.18.77.254:18787/v1/identity/networks/$net/nodes/node-$1/status"; }
wait_applied() {
  local n="$1"
  for _ in $(seq 1 100); do
    if status_json "$n" | python3 -c 'import json,sys;x=json.load(sys.stdin);r=x.get("lastReport") or {};sys.exit(0 if x["freshness"]=="recent" and not x["publicationPending"] and r.get("status")=="applied" and r.get("appliedRevision")==x["desiredRevision"] else 1)' 2>/dev/null; then return; fi
    sleep .2
  done
  echo "node-$n did not report applied state" >&2; return 1
}
wait_revision() {
  local expected="$1" b_after="${2:-0}" status_a status_b
  for _ in $(seq 1 100); do
    status_a="$(status_json a)" || status_a='unavailable'
    status_b="$(status_json b)" || status_b='unavailable'
    if python3 - "$expected" "$b_after" "$status_a" "$status_b" 2>/dev/null <<'PY'
import json
import sys

def applied_at_revision(status, revision, report_after):
    report = status.get("lastReport") or {}
    return (
        status["freshness"] == "recent"
        and status["publicationPending"] is False
        and report.get("status") == "applied"
        and report.get("appliedRevision") == status["desiredRevision"] == revision
        and report["receivedAt"] > report_after
    )

revision_a, revision_b = map(int, sys.argv[1].split())
b_after = int(sys.argv[2])
status_a, status_b = map(json.loads, sys.argv[3:5])
sys.exit(0 if applied_at_revision(status_a, revision_a, 0) and applied_at_revision(status_b, revision_b, b_after) else 1)
PY
    then return; fi
    sleep .2
  done
  printf 'Timed out waiting for applied revisions (A, B): %s\nnode-a: %s\nnode-b: %s\n' "$expected" "$status_a" "$status_b" >&2
  return 1
}
wait_decision() {
  local verdict="$1" revision="$2" policy_id="${3:-}"
  for _ in $(seq 1 100); do
    if "${target_bin_dir}/vnet" --decision-audit-db "$tmp/decision-b.db" decision-audit events --limit 100 >"$tmp/decisions.json" &&
      python3 - "$tmp/decisions.json" "$net" "$verdict" "$revision" "$policy_id" <<'PY'
import json, sys
path, network, verdict, revision, policy_id = sys.argv[1:]
with open(path) as data:
    events = json.load(data)["events"]
matched = [e for e in events if e["host_id"] == "node-b" and e["network_id"] == network
           and e["direction"].lower() == "forward" and (not policy_id or e["policy_id"] == policy_id)
           and e["verdict"].lower() == verdict and e["reason"].lower() in ("policy", "defaultdeny")
           and e["applied_revision"] == int(revision)]
sys.exit(0 if matched and all(len(e["enforcement_fingerprint"] or "") == 64 and
         e["attribution"].lower() == "unknown" and e["endpoint_id"] is None for e in matched) else 1)
PY
    then
      return
    fi
    sleep .1
  done
  echo "node-b decision audit did not record $verdict for applied revision $revision" >&2
  "${target_bin_dir}/vnet" --decision-audit-db "$tmp/decision-b.db" decision-audit status >&2 || true
  "${target_bin_dir}/vnet" --decision-audit-db "$tmp/decision-b.db" decision-audit events --limit 100 >&2 || true
  local router
  router="$(nsrun "$worker_b" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')"
  if [[ -n "$router" ]]; then
    echo "--- node-b router audit rules ($router) ---" >&2
    nsrun "$worker_b" ip netns exec "$router" nft -a list table inet vnet >&2 || true
    echo "--- node-b router Netlink sockets ---" >&2
    nsrun "$worker_b" ip netns exec "$router" cat /proc/net/netlink >&2 || true
    echo "--- node-b NFLOG groups ---" >&2
    nsrun "$worker_b" ip netns exec "$router" cat /proc/net/netfilter/nfnetlink_log >&2 || true
    echo "node-b agent PID: $agent_b" >&2
    if [[ -r "/proc/$agent_b/cmdline" ]]; then
      tr '\0' ' ' <"/proc/$agent_b/cmdline" >&2 || true
      echo >&2
    fi
  fi
  return 1
}
wait_exported_decision() {
  local verdict="$1" revision="$2" policy_id="${3:-}"
  for _ in $(seq 1 100); do
    if python3 - "$tmp/control.db" "$net" "$verdict" "$revision" "$policy_id" <<'PY' 2>/dev/null
import json, sqlite3, sys
db, network, verdict, revision, policy_id = sys.argv[1:]
rows = sqlite3.connect(db).execute(
    "SELECT node,network,event_json FROM exported_decision_events ORDER BY id"
).fetchall()
matched = False
for node, scope, raw in rows:
    event = json.loads(raw)
    if (node == "node-b" and scope == network and event.get("verdict", "").lower() == verdict
        and event.get("reason", "").lower() in ("policy", "defaultdeny")
        and (not policy_id or event["policy_id"] == policy_id) and event.get("direction", "").lower() == "forward"
        and event.get("applied_revision") == int(revision)):
        matched = True
        assert event["attribution"].lower() == "unknown" and event.get("endpoint_id") is None
        assert not any(key in event for key in ("source_ip", "destination_ip", "source_port", "destination_port", "packet"))
sys.exit(0 if matched else 1)
PY
    then return; fi
    sleep .1
  done
  echo "controller did not receive privacy-limited $verdict event for revision $revision" >&2
  python3 - "$tmp/control.db" <<'PY' >&2 || true
import sqlite3,sys
print(*sqlite3.connect(sys.argv[1]).execute("SELECT node,network,event_json FROM exported_decision_events ORDER BY id"), sep="\n")
PY
  return 1
}
wait_capture() {
  local revision="$1" router rules groups
  router="$(nsrun "$worker_b" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')"
  [[ -n "$router" ]] || { echo "node-b router namespace missing before capture test" >&2; return 1; }
  for _ in $(seq 1 100); do
    rules="$(nsrun "$worker_b" ip netns exec "$router" nft list chain inet vnet forward 2>/dev/null)" || rules=''
    groups="$(nsrun "$worker_b" ip netns exec "$router" cat /proc/net/netfilter/nfnetlink_log 2>/dev/null)" || groups=''
    if grep -Eq "log prefix \"v1:${revision}:[0-9a-f]{32}:allow\" group 17" <<<"$rules" \
      && awk '$1 == 17 && $2 > 0 { found=1 } END { exit !found }' <<<"$groups"; then
      return
    fi
    sleep .1
  done
  echo "node-b decision capture was not ready for revision $revision" >&2
  printf '%s\n' "$rules" >&2
  printf '%s\n' "$groups" >&2
  return 1
}
wait_applied a
start_agent b "$worker_b" "$tmp/b.wg.key" 172.31.0.2 51821 agent_b
wait_applied b
initial_b_revision="$(status_json b | python3 -c 'import json,sys; print(json.load(sys.stdin)["lastReport"]["appliedRevision"])')"
wait_capture "$initial_b_revision"

find_epns() {
  local worker="$1" wanted="$2"
  nsrun "$worker" ip netns list | awk '{print $1}' | while read -r ns; do
    if nsrun "$worker" ip -n "$ns" -o -4 addr show dev eth0 2>/dev/null | grep -q " $wanted/"; then echo "$ns"; return; fi
  done
}
epns_a="$(find_epns "$worker_a" "$addr_a")"; epns_b="$(find_epns "$worker_b" "$addr_b")"
[[ -n "$epns_a" && -n "$epns_b" ]] || { echo "remote workload namespaces were not created" >&2; exit 1; }
nsenter -t "$worker_a" -m -n -- ip netns exec "$epns_a" python3 -u -m http.server 18080 --bind "$addr_a" >"$tmp/http-a.log" 2>&1 & http_pid_a=$!
nsenter -t "$worker_b" -m -n -- ip netns exec "$epns_b" python3 -u -m http.server 18080 --bind "$addr_b" >"$tmp/http-b.log" 2>&1 & http_pid_b=$!
for _ in $(seq 1 80); do nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_a:18080/" >/dev/null 2>&1 && break; sleep .1; done
nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_a:18080/" >/dev/null
for _ in $(seq 1 80); do nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18080/" >/dev/null 2>&1 && break; sleep .1; done
nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 3 "http://$addr_b:18080/" >/dev/null
wait_decision allow "$initial_b_revision"
wait_exported_decision allow "$initial_b_revision"
# The ICMP rule selects only subnets. A's source reaches B over the tunnel,
# so B must retain and export an unknown source even with both IDs enrolled.
nsrun "$worker_a" ip netns exec "$epns_a" ping -c 1 -W 3 "$addr_b" >/dev/null
icmp_policy="$(printf 'local|%s|workloads|workloads|*|*|icmp||allow' "$net" | sha256sum | cut -c1-32)"
wait_decision allow "$initial_b_revision" "$icmp_policy"
wait_exported_decision allow "$initial_b_revision" "$icmp_policy"

# Same-revision route drift must be repaired before the lease gate is renewed.
router_b="$(nsrun "$worker_b" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')"
[[ -n "$router_b" ]] || { echo "remote router namespace missing before drift test" >&2; exit 1; }
route_b="$(nsrun "$worker_b" ip -n "$router_b" -j -4 route show table main | python3 -c 'import json,sys; addr=sys.argv[1]; rows=[r for r in json.load(sys.stdin) if r.get("dst") in (addr,addr+"/32")]; print(rows[0].get("dev", ""))' "$addr_b")"
[[ -n "$route_b" ]] || { echo "remote endpoint host route missing before drift test" >&2; exit 1; }
nsrun "$worker_b" ip -n "$router_b" route del "$addr_b/32" dev "$route_b"
for _ in $(seq 1 100); do
  if nsrun "$worker_b" ip -n "$router_b" -j -4 route show table main | python3 -c 'import json,sys; addr=sys.argv[1]; sys.exit(0 if any(r.get("dst") in (addr,addr+"/32") for r in json.load(sys.stdin)) else 1)' "$addr_b"; then break; fi
  sleep .1
done
nsrun "$worker_b" ip -n "$router_b" -j -4 route show table main | python3 -c 'import json,sys; addr=sys.argv[1]; sys.exit(0 if any(r.get("dst") in (addr,addr+"/32") for r in json.load(sys.stdin)) else 1)' "$addr_b" || { echo "remote agent did not repair endpoint route drift" >&2; exit 1; }
nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 3 "http://$addr_b:18080/" >/dev/null

# Same-revision endpoint-link drift must close and stage the router before the
# lease is renewed. Keep routes and addresses intact so only link health changes.
nsrun "$worker_b" ip -n "$epns_b" -o link show dev eth0 | grep -q '<[^>]*UP' || {
  echo "endpoint link was not up before the drift injection" >&2; exit 1;
}
nsrun "$worker_b" ip -n "$epns_b" link set dev eth0 down
if nsrun "$worker_b" ip -n "$epns_b" -o link show dev eth0 | grep -q '<[^>]*UP'; then
  echo "endpoint link drift injection did not take the link down" >&2; exit 1
fi
echo "Injected same-revision endpoint link drift on $epns_b"
for _ in $(seq 1 60); do
  nsrun "$worker_b" ip -n "$epns_b" -o link show dev eth0 | grep -q '<[^>]*UP' && break
  sleep .2
done
nsrun "$worker_b" ip -n "$epns_b" -o link show dev eth0 | grep -q '<[^>]*UP' || {
  echo "remote agent renewed the same revision without repairing endpoint link drift" >&2; exit 1;
}
echo "Remote agent repaired same-revision endpoint link drift"
nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 3 "http://$addr_b:18080/" >/dev/null

# Same-revision endpoint-address drift must also trigger repair before the
# remote lease is renewed; the router host route alone is not sufficient.
nsrun "$worker_b" ip -n "$epns_b" addr show dev eth0 | grep -Fq "$addr_b/32" || {
  echo "endpoint address was absent before the drift injection" >&2; exit 1;
}
nsrun "$worker_b" ip -n "$epns_b" addr flush dev eth0
if nsrun "$worker_b" ip -n "$epns_b" -o -4 addr show dev eth0 | grep -Fq "$addr_b/32"; then
  echo "endpoint address drift injection did not remove the assigned address" >&2; exit 1
fi
echo "Injected same-revision endpoint address drift on $epns_b"
for _ in $(seq 1 60); do
  nsrun "$worker_b" ip -n "$epns_b" -o -4 addr show dev eth0 | grep -Fq " $addr_b/32 " && break
  sleep .2
done
nsrun "$worker_b" ip -n "$epns_b" -o -4 addr show dev eth0 | grep -Fq " $addr_b/32 " || {
  echo "remote agent renewed the same revision without repairing endpoint address drift" >&2; exit 1;
}
echo "Remote agent repaired same-revision endpoint address drift"
nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 3 "http://$addr_b:18080/" >/dev/null

desired_revisions() {
  local previous="${1:-0 0}" status_a status_b
  status_a="$(status_json a)" || return 1
  status_b="$(status_json b)" || return 1
  python3 - "$previous" "$status_a" "$status_b" <<'PY'
import json
import sys

previous = list(map(int, sys.argv[1].split()))
statuses = list(map(json.loads, sys.argv[2:4]))
revisions = [status["desiredRevision"] for status in statuses]
if any(status["publicationPending"] for status in statuses) or any(
    current <= old for current, old in zip(revisions, previous)
):
    sys.exit(1)
print(*revisions)
PY
}

publish_policy() {
  local action="$1" previous_etag="$rev" previous_revisions
  local -n published_revisions="$2"
  previous_revisions="$(desired_revisions)"
  python3 - "$tmp/network.json" "$action" <<'PY'
import json
import sys

path, action = sys.argv[1:3]
with open(path) as source:
    config = json.load(source)
policy = config["policies"][0]
policy.update(name=f"{action}-http", action=action)
config["policies"] = [policy]
with open(path, "w") as target:
    json.dump(config, target)
PY
  "${admin[@]}" -fsS --max-time 5 -D "$headers" -o /dev/null -H "If-Match: $rev" -H 'Content-Type: application/json' -d @"$tmp/network.json" "https://198.18.77.254:18787/v1/networks"
  rev="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$headers" | tail -1)"
  [[ -n "$rev" && "$rev" != "$previous_etag" ]] || { echo "policy update did not return a new ETag" >&2; return 1; }
  # The ETag versions the network config. Each node gets its own authority revision.
  for _ in $(seq 1 100); do
    if published_revisions="$(desired_revisions "$previous_revisions" 2>/dev/null)"; then return; fi
    sleep .2
  done
  echo "Both authority revisions did not advance past $previous_revisions for $action policy (ETag $rev)" >&2
  status_json a >&2 || true
  status_json b >&2 || true
  return 1
}

expect_http_denied() {
  local direction="$1" worker="$2" namespace="$3" address="$4" result=0
  nsrun "$worker" ip netns exec "$namespace" curl -sS --max-time 2 "http://$address:18080/" >/dev/null 2>&1 || result=$?
  case "$result" in
    7|28) return 0 ;; # Connection failed or timed out.
    0) echo "revisions (A, B) $expected_revisions unexpectedly allowed HTTP $direction" >&2 ;;
    *) echo "revisions (A, B) $expected_revisions HTTP probe $direction failed with exit $result" >&2 ;;
  esac
  return 1
}

start_restart_observer() {
  # Timestamp notifications for the IPv4 lease expiry, and keep the monitor PID
  # in the fixture's cleanup trap. Observe B directly since A can block traffic.
  nsenter -t "$worker_b" -m -n -- ip netns exec "$router_b" nft -a monitor \
    > >(while IFS= read -r event; do printf '%s\t%s\n' "$EPOCHREALTIME" "$event"; done >"$tmp/restart-monitor.log") \
    2>"$tmp/restart-monitor-error.log" & observer_pid=$!
  for _ in $(seq 1 100); do
    kill -0 "$observer_pid" 2>/dev/null || break
    nsrun "$worker_b" ip netns exec "$router_b" nft create table inet vnet_test_restart_ready
    nsrun "$worker_b" ip netns exec "$router_b" nft delete table inet vnet_test_restart_ready
    if grep -Eq '(add|create) table inet vnet_test_restart_ready' "$tmp/restart-monitor.log"; then return; fi
    sleep .02
  done
  echo "node-b nft monitor did not capture the readiness marker" >&2
  return 1
}

check_restart_observer() {
  # Each generation is an atomic commit. The controller's deny policy must
  # hold throughout restart. Check the IPv4 lease gate at both boundaries.
  python3 - "$tmp/restart-monitor.log" "$addr_a" "$addr_b" <<'PY'
import re
import sys

path, source, destination = sys.argv[1:]
selector = re.escape(f"ip saddr {source} ip daddr {destination} tcp dport 18080")
policy_rule = re.compile(
    rf'add rule inet vnet forward .*{selector} .* (accept|drop) comment "policy:(?:allow|deny)-http" # handle (\d+)'
)
policy_delete = re.compile(r"delete rule inet vnet forward handle (\d+)")
gate_element = "element inet vnet_lease active_family { ipv4 "
gate_timeout = re.compile(r"expires (?:(\d+)s)?(?:(\d+)ms)? : accept")
window = "table inet vnet_test_restart_window"
rules = {}
expires = 0
calibrated_allow = False
phase = "before"
boundary = ""
generation = None

with open(path) as events:
    for line in events:
        timestamp, event = line.rstrip().split("\t", 1)
        if rule := policy_rule.fullmatch(event):
            verdict, handle = rule.groups()
            rules[handle] = verdict
        elif deleted := policy_delete.fullmatch(event):
            rules.pop(deleted[1], None)
        elif event == "delete table inet vnet" or event.startswith(
            ("delete table inet vnet ", "delete chain inet vnet forward")
        ):
            rules.clear()
        elif event.startswith(f"add {gate_element}"):
            expiry = gate_timeout.search(event)
            if expiry is None:
                sys.exit(f"Could not read node-b IPv4 lease event: {event}")
            seconds, milliseconds = expiry.groups()
            expires = float(timestamp) + int(seconds or 0) + int(milliseconds or 0) / 1000
        elif event.startswith((f"delete {gate_element}", "delete map inet vnet_lease active_family", "delete table inet vnet_lease")):
            expires = 0
        elif event.startswith((f"add {window}", f"create {window}")):
            boundary = "begin"
        elif event.startswith(f"delete {window}"):
            boundary = "end"
        elif event.startswith("# new generation "):
            updated_generation = int(event.split()[3])
            if generation is not None and updated_generation != generation + 1:
                sys.exit(f"node-b monitor missed an nft generation after {generation}")
            generation = updated_generation
            gate_open = float(timestamp) < expires
            verdict = next(iter(rules.values()), None)
            if phase == "before" and gate_open and verdict == "accept":
                calibrated_allow = True
            if boundary == "begin":
                if not calibrated_allow or not gate_open or verdict != "drop":
                    sys.exit("node-b monitor did not observe the preceding allow and current deny with an open gate")
                phase = "during"
            if phase == "during" and verdict == "accept":
                sys.exit(f"node-b committed an HTTP allow during restart ({event})")
            if boundary == "end":
                if phase != "during" or not gate_open or verdict != "drop":
                    sys.exit("node-b monitor did not observe deny with an open gate after restart")
                break
            boundary = ""
    else:
        sys.exit("node-b monitor missed the end of the restart window")
PY
}

stop_restart_observer() {
  local window_closed=""
  nsrun "$worker_b" ip netns exec "$router_b" nft delete table inet vnet_test_restart_window
  for _ in $(seq 1 100); do
    kill -0 "$observer_pid" 2>/dev/null || break
    if awk '/delete table inet vnet_test_restart_window/ { ending = 1 }
            ending && /# new generation / { seen = 1 } END { exit !seen }' "$tmp/restart-monitor.log"; then
      window_closed=1
      break
    fi
    sleep .02
  done
  [[ -n "$window_closed" && ! -s "$tmp/restart-monitor-error.log" ]] || {
    echo "node-b nft monitor did not capture the restart window cleanly" >&2; return 1;
  }
  kill "$observer_pid"
  wait "$observer_pid" 2>/dev/null || true
  observer_pid=""
  check_restart_observer
}

# Verify each directional policy after both agents acknowledge that revision.
for round in 1 2 3; do
  for action in deny allow; do
    if [[ "$round" == 1 && "$action" == allow ]]; then start_restart_observer; fi
    publish_policy "$action" expected_revisions
    wait_revision "$expected_revisions"
    nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_a:18080/" >/dev/null
    nsrun "$worker_b" ip netns exec "$epns_b" curl -fsS --max-time 2 "http://$addr_b:18080/" >/dev/null
    if [[ "$action" == deny ]]; then
      expect_http_denied A-to-B "$worker_a" "$epns_a" "$addr_b"
      expect_http_denied B-to-A "$worker_b" "$epns_b" "$addr_a"
      if [[ "$round" == 1 ]]; then
        revision_b="${expected_revisions##* }"
        wait_decision deny "$revision_b"
        wait_exported_decision deny "$revision_b"
      fi
      if [[ "$round" == 2 ]]; then
        nsrun "$worker_b" ip netns exec "$router_b" nft create table inet vnet_test_restart_window
        kill -KILL "$agent_b"
        wait "$agent_b" 2>/dev/null || true
        agent_b=""
        # Require a report newer than the SIGKILL so B's old report cannot pass.
        stopped_at="$(date +%s)"
        start_agent b "$worker_b" "$tmp/b.wg.key" 172.31.0.2 51821 agent_b
        wait_revision "$expected_revisions" "$stopped_at"
        nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_a:18080/" >/dev/null
        nsrun "$worker_b" ip netns exec "$epns_b" curl -fsS --max-time 2 "http://$addr_b:18080/" >/dev/null
        expect_http_denied A-to-B "$worker_a" "$epns_a" "$addr_b"
        expect_http_denied B-to-A "$worker_b" "$epns_b" "$addr_a"
        stop_restart_observer
        echo "Agent B enforced deny with an open IPv4 gate before and after restart, with no intervening committed allow"
        echo "Agent B restarted and both agents acknowledged deny revisions (A, B): $expected_revisions"
      fi
    else
      nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_b:18080/" >/dev/null
      expect_http_denied B-to-A "$worker_b" "$epns_b" "$addr_a"
    fi
    echo "Both agents applied $action revisions (A, B): $expected_revisions and enforced the expected HTTP policy"
  done
done

# Block the WireGuard underlay and verify the agent reports degradation without
# opening a plaintext path. Restore UDP and require status plus encrypted traffic
# to recover after a fresh handshake.
start_tunnel_loss
for _ in $(seq 1 240); do
  if status_json a | python3 -c 'import json,sys;x=json.load(sys.stdin);r=x.get("lastReport") or {};sys.exit(0 if r.get("status")=="degraded" else 1)' 2>/dev/null; then break; fi
  sleep 1
done
status_json a | python3 -c 'import json,sys;x=json.load(sys.stdin);r=x.get("lastReport") or {};sys.exit(0 if r.get("status")=="degraded" else 1)' || { echo "agent did not report tunnel loss as degraded" >&2; exit 1; }
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_b:18080/" >/dev/null 2>&1; then
  echo "cross-host traffic passed while the WireGuard underlay was blocked" >&2; exit 1
fi
stop_tunnel_loss
for _ in $(seq 1 90); do
  if status_json a | python3 -c 'import json,sys;x=json.load(sys.stdin);r=x.get("lastReport") or {};sys.exit(0 if r.get("status")=="applied" else 1)' 2>/dev/null && nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_b:18080/" >/dev/null 2>&1; then break; fi
  sleep 1
done
wait_applied a
nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_b:18080/" >/dev/null || { echo "cross-host traffic did not recover after WireGuard tunnel restoration" >&2; exit 1; }

# Keep agent A running and crash agent B while the controller is unavailable.
# Existing grants are bounded by kernel timers; neither process recovery nor a
# persisted accepted snapshot may keep or reopen a gate without fresh authority.
expiry_a="$(status_json a | python3 -c 'import json,sys;print(json.load(sys.stdin)["lastReport"]["grantExpiresAt"])')"
expiry_b="$(status_json b | python3 -c 'import json,sys;print(json.load(sys.stdin)["lastReport"]["grantExpiresAt"])')"
outage_deadline=$(( (expiry_a > expiry_b ? expiry_a : expiry_b) + 2 ))
kill "$daemon_pid"; wait "$daemon_pid" 2>/dev/null || true; daemon_pid=""
# Crash agent B while it has a persisted, unexpired grant. Its on-disk
# authority watermark must survive SIGKILL, but cannot renew the kernel gate.
[[ -s "$tmp/b.accepted" ]] || { echo "agent B did not persist its accepted authority" >&2; exit 1; }
accepted_identity="$(python3 - "$tmp/b.accepted" <<'PY'
import json,sys
state=json.load(open(sys.argv[1]))
assert state["controller"] == "emulated"
assert state["node"] == "node-b"
assert state["network"]
assert state["revision"] > 0
print(state["controller"], state["node"], state["network"], state["revision"])
PY
)"
crashed_agent_b="$agent_b"
kill -KILL "$crashed_agent_b" 2>/dev/null || true
wait "$crashed_agent_b" 2>/dev/null || true
if kill -0 "$crashed_agent_b" 2>/dev/null; then
  echo "SIGKILLed agent B is still running" >&2
  exit 1
fi
agent_b=""
for _ in $(seq 1 80); do
  now="$(date +%s)"
  (( now >= outage_deadline )) && break
  sleep .25
done
(( "$(date +%s)" >= outage_deadline )) || { echo "controller outage lease deadline was not reached" >&2; exit 1; }
kill -0 "$agent_a" 2>/dev/null || { echo "agent A exited during controller outage" >&2; exit 1; }
for node in a b; do
  workervar="worker_$node"; worker="${!workervar}"
  router="$(nsrun "$worker" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')"
  [[ -n "$router" ]] || { echo "remote router namespace missing during controller outage" >&2; exit 1; }
  lease_map="$(nsrun "$worker" ip netns exec "$router" nft list map inet vnet_lease active_family 2>/dev/null || true)"
  if grep -Eq 'ipv[46][[:space:]]+:[[:space:]]+accept' <<<"$lease_map"; then
    echo "node-$node lease gate remained open during controller outage" >&2; exit 1
  fi
done
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18080/" >/dev/null 2>&1; then
  echo "cross-host traffic passed after controller lease expiry" >&2; exit 1
fi
# Restart from the same accepted-state file while the controller is still
# offline. A prior persisted snapshot cannot reopen either kernel family.
start_agent b "$worker_b" "$tmp/b.wg.key" 172.31.0.2 51821 agent_b
sleep 2
kill -0 "$agent_b" 2>/dev/null || { echo "restarted agent B exited during controller outage" >&2; exit 1; }
restarted_identity="$(python3 - "$tmp/b.accepted" <<'PY'
import json,sys
state=json.load(open(sys.argv[1]))
print(state["controller"], state["node"], state["network"], state["revision"])
PY
)"
[[ "$restarted_identity" == "$accepted_identity" ]] || { echo "offline restart changed the accepted authority watermark" >&2; exit 1; }
lease_map="$(nsrun "$worker_b" ip netns exec "$router_b" nft list map inet vnet_lease active_family 2>/dev/null || true)"
if grep -Eq 'ipv[46][[:space:]]+:[[:space:]]+accept' <<<"$lease_map"; then
  echo "restarted agent reopened its gate without fresh controller authority" >&2; exit 1
fi
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18080/" >/dev/null 2>&1; then
  echo "traffic passed after agent restart without controller authority" >&2; exit 1
fi
start_daemon
wait_applied a; wait_applied b
nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_b:18080/" >/dev/null || { echo "agents did not recover after controller restoration" >&2; exit 1; }

# Stop the second agent, wait for controller grant expiry and verify local lease closure.
kill "$agent_b"; wait "$agent_b" 2>/dev/null || true; agent_b=""
expiry="$(status_json b | python3 -c 'import json,sys;print(json.load(sys.stdin)["lastReport"]["grantExpiresAt"])')"
for _ in $(seq 1 60); do now="$(date +%s)"; (( now > expiry + 2 )) && break; sleep .5; done
router_b="$(nsrun "$worker_b" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')"
[[ -n "$router_b" ]] || { echo "remote router namespace missing during expiry check" >&2; exit 1; }
for _ in $(seq 1 40); do
  lease_map="$(nsrun "$worker_b" ip netns exec "$router_b" nft list map inet vnet_lease active_family 2>/dev/null || true)"
  if ! grep -Eq 'ipv[46][[:space:]]+:[[:space:]]+accept' <<<"$lease_map"; then break; fi
  sleep .25
done
if grep -Eq 'ipv[46][[:space:]]+:[[:space:]]+accept' <<<"$lease_map"; then echo "expired lease map still opens a protocol family" >&2; exit 1; fi
for _ in $(seq 1 20); do
  if ! nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18080/" >/dev/null 2>&1; then break; fi
  sleep .1
done
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18080/" >/dev/null 2>&1; then echo "cross-host traffic passed after remote lease expiry" >&2; exit 1; fi
start_agent b "$worker_b" "$tmp/b.wg.key" 172.31.0.2 51821 agent_b
wait_applied b
nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 2 "http://$addr_b:18080/" >/dev/null

# Revoking the registered client fingerprint makes the next pull fail closed.
"${admin[@]}" -fsS -X DELETE "https://198.18.77.254:18787/v1/identity/networks/$net/nodes/node-b/agent-credential" >/dev/null
revoked_status="$(curl -sS --cacert "$tmp/ca.crt" --cert "$tmp/node-b.crt" --key "$tmp/node-b.key" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"network":"'"$net"'","challenge":"revoked-check"}' https://198.18.77.254:18787/v1/agent/pull)"
[[ "$revoked_status" == 401 ]] || { echo "revoked agent credential returned HTTP $revoked_status, expected 401" >&2; exit 1; }
for _ in $(seq 1 80); do
  if ! nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18080/" >/dev/null 2>&1; then break; fi
  sleep .25
done
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18080/" >/dev/null 2>&1; then echo "revoked agent remained able to pass traffic" >&2; exit 1; fi

echo "remote agent emulation passed (initial apply, remote NFLOG decision capture, cross-host HTTP, policy propagation, tunnel loss and recovery, controller outage, SIGKILL/restart from accepted state without stale gate reopen, fresh-authority recovery, agent expiry/recovery, credential revocation)"
