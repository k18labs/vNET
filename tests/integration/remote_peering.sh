#!/usr/bin/env bash
# Same-kernel two-host emulation for direct network peering. Host network,
# router, workload, and mount views are isolated, but WireGuard shares one
# physical kernel. This does not replace physical multi-host acceptance.
set -euo pipefail

[[ "$(id -u)" == 0 ]] || { echo "run as root; this creates network and mount namespaces" >&2; exit 2; }
if [[ "${VNET_REMOTE_NS_REEXEC:-}" != 1 ]]; then
  command -v unshare >/dev/null || { echo "missing prerequisite: unshare" >&2; exit 2; }
  unshare --mount --propagation private env VNET_REMOTE_NS_REEXEC=1 bash "$0" "$@"
  exit $?
fi

for cmd in ip nsenter mount curl openssl python3 wg nft conntrack sha256sum; do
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
target_dir="${VNET_TARGET_DIR:-target}"
target_bin_dir="$target_dir/debug"
[[ "$target_bin_dir" == /* ]] || target_bin_dir="${PWD}/${target_bin_dir}"
for exe in "$target_bin_dir"/vnetd "$target_bin_dir"/vnet-agent; do
  [[ -x "$exe" ]] || { echo "missing $exe (build vnetd and vnet-agent first)" >&2; exit 2; }
done

echo "Running same-kernel direct-peering emulation; physical multi-host acceptance remains separate."
mount --make-rprivate /
umask 077
tmp="$(mktemp -d)"
tag="vrp$$"
bridge="br${tag:0:10}"
host_a="a${tag:0:10}"
host_b="b${tag:0:10}"
worker_a=""
worker_b=""
daemon_pid=""
agent_a=""
agent_b=""
http_pid=""
http_pid_a=""
http_pid_b_unselected=""
http_pid_holder=""
echo_pid=""
traffic_pid=""
cleanup() {
  local result=$?
  set +e
  if (( result != 0 )); then
    if [[ -n "${VNET_REMOTE_ARTIFACT_DIR:-}" ]]; then
      mkdir -p "$VNET_REMOTE_ARTIFACT_DIR"
      cp -a "$tmp" "$VNET_REMOTE_ARTIFACT_DIR/peering-$(date +%s)"
    fi
    for log in "$tmp"/vnetd.log "$tmp"/agent-a.log "$tmp"/agent-b.log "$tmp"/http.log "$tmp"/http-a.log "$tmp"/http-b-unselected.log "$tmp"/http-holder.log "$tmp"/echo-server.log "$tmp"/traffic-client.csv "$tmp"/selector-removal.csv "$tmp"/selector-removal-client.log; do
      if [[ -f "$log" ]]; then echo "--- $log ---" >&2; tail -n 100 "$log" >&2; fi
    done
    for worker in "$worker_a" "$worker_b"; do
      if [[ -n "$worker" ]]; then
        echo "--- namespace diagnostics for worker $worker ---" >&2
        nsenter -t "$worker" -m -- ip netns list >&2
        while read -r namespace _; do
          if [[ "$namespace" == vnet-e-* ]]; then
            echo "--- endpoint firewall namespace $namespace ---" >&2
            nsenter -t "$worker" -m -- ip netns exec "$namespace" ip -br addr >&2
            nsenter -t "$worker" -m -- ip netns exec "$namespace" ip route >&2
            nsenter -t "$worker" -m -- ip netns exec "$namespace" ss -lntp >&2
            nsenter -t "$worker" -m -- ip netns exec "$namespace" nft list table inet vnet >&2
          fi
          [[ "$namespace" == vnet-r-* ]] || continue
          nsenter -t "$worker" -m -- ip netns exec "$namespace" ip -br addr >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" ip route >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" ip -d link show dev vnet-wg0 >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" ip -4 route show table 254 >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" ip -6 route show table 254 >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" wg show >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" nft list table inet vnet >&2
          nsenter -t "$worker" -m -- ip netns exec "$namespace" nft list table inet vnet_lease >&2
        done < <(nsenter -t "$worker" -m -- ip netns list)
      fi
    done
    echo "Preserving failed run data in $tmp" >&2
  fi
  for p in "$http_pid" "$http_pid_a" "$http_pid_b_unselected" "$http_pid_holder" "$echo_pid" "$traffic_pid" "$agent_a" "$agent_b" "$daemon_pid" "$worker_a" "$worker_b"; do
    [[ -n "$p" ]] && kill "$p" 2>/dev/null
  done
  for p in "$http_pid" "$http_pid_a" "$http_pid_b_unselected" "$http_pid_holder" "$echo_pid" "$traffic_pid" "$agent_a" "$agent_b" "$daemon_pid" "$worker_a" "$worker_b"; do
    [[ -n "$p" ]] && wait "$p" 2>/dev/null
  done
  ip netns del "$host_a" 2>/dev/null
  ip netns del "$host_b" 2>/dev/null
  ip link del "$bridge" 2>/dev/null
  (( result == 0 )) && rm -rf "$tmp"
}
trap cleanup EXIT

mkdir -p "$tmp"/{host-a,host-b,run-a,run-b,netns-a,netns-b,vnet-a,vnet-b,dns-a,dns-b,etc-a,etc-b,routers-a,routers-b}
ip link add "$bridge" type bridge
ip addr add 198.18.78.254/24 dev "$bridge"
ip addr add 198.18.78.1/32 dev "$bridge"
ip addr add 198.18.78.2/32 dev "$bridge"
ip link set "$bridge" up
ip netns add "$host_a"; ip netns add "$host_b"
ip link add "va${tag:0:8}" type veth peer name "vha${tag:0:8}"
ip link set "vha${tag:0:8}" netns "$host_a"
ip link set "va${tag:0:8}" master "$bridge"; ip link set "va${tag:0:8}" up
ip -n "$host_a" link set lo up
ip -n "$host_a" link set "vha${tag:0:8}" name underlay
ip -n "$host_a" addr add 198.18.78.11/24 dev underlay; ip -n "$host_a" link set underlay up
ip link add "vb${tag:0:8}" type veth peer name "vhb${tag:0:8}"
ip link set "vhb${tag:0:8}" netns "$host_b"
ip link set "vb${tag:0:8}" master "$bridge"; ip link set "vb${tag:0:8}" up
ip -n "$host_b" link set lo up
ip -n "$host_b" link set "vhb${tag:0:8}" name underlay
ip -n "$host_b" addr add 198.18.78.12/24 dev underlay; ip -n "$host_b" link set underlay up

start_worker() {
  local ns="$1" pidfile="$2" runtime="$3"
  ip netns exec "$ns" unshare --mount --propagation private bash -c '
    set -eu; mount --make-rprivate /
    for spec in "/run/netns:$1/netns" "/run/vnet-writers:$1/vnet" "/run/vnet-overlay-owners:$1/vnet" "/run/vnet-dns-control:$1/dns" "/etc/netns:$1/etc" "/var/lib/vnet-agent:$1/routers"; do
      dest=${spec%%:*}; src=${spec#*:}; mkdir -p "$dest" "$src"; mount --bind "$src" "$dest"
    done
    echo $$ >"$2"; exec sleep infinity
  ' _ "$runtime" "$pidfile" >"$pidfile.log" 2>&1 &
  local p=$!
  for _ in $(seq 1 100); do [[ -s "$pidfile" ]] && { cat "$pidfile"; return; }; sleep .05; done
  echo "host namespace worker failed to start" >&2; return 1
}
worker_a="$(start_worker "$host_a" "$tmp/worker-a.pid" "$tmp/run-a")"
worker_b="$(start_worker "$host_b" "$tmp/worker-b.pid" "$tmp/run-b")"

make_cert() {
  local name="$1" eku="$2" san="$3"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$tmp/$name.key" -out "$tmp/$name.csr" -subj "/CN=$name" >/dev/null 2>&1
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%s\n%s\n' "$eku" "$san" >"$tmp/$name.ext"
  openssl x509 -req -in "$tmp/$name.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -out "$tmp/$name.crt" -days 2 -sha256 -extfile "$tmp/$name.ext" >/dev/null 2>&1
  chmod 600 "$tmp/$name.key"
}
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/ca.key" -out "$tmp/ca.crt" -days 2 -sha256 -subj /CN=vnet-peering-test-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1
chmod 600 "$tmp/ca.key"
make_cert server serverAuth 'subjectAltName=IP:198.18.78.254'
make_cert admin clientAuth ''
make_cert peer-a clientAuth ''
make_cert peer-b clientAuth ''
wg genkey >"$tmp/a.wg.key"; wg pubkey <"$tmp/a.wg.key" >"$tmp/a.wg.pub"
wg genkey >"$tmp/b.wg.key"; wg pubkey <"$tmp/b.wg.key" >"$tmp/b.wg.pub"
chmod 600 "$tmp"/*.wg.key
token="0123456789abcdef0123456789abcdef"; printf '%s\n' "$token" >"$tmp/token"; chmod 600 "$tmp/token"
nsrun() { nsenter -t "$1" -m -n -- "${@:2}"; }
daemon_args=(--db "$tmp/control.db" --identity-db "$tmp/identity.db" --listen 198.18.78.254:18788 --tls-cert "$tmp/server.crt" --tls-key "$tmp/server.key" --client-ca "$tmp/ca.crt" --api-token-file "$tmp/token" --agent-controller-id peer-emulated --agent-lease-seconds 12)
"$target_bin_dir/vnetd" "${daemon_args[@]}" >"$tmp/vnetd.log" 2>&1 & daemon_pid=$!
admin=(curl -sS --cacert "$tmp/ca.crt" --cert "$tmp/admin.crt" --key "$tmp/admin.key" -H "Authorization: Bearer $token")
for _ in $(seq 1 100); do "${admin[@]}" https://198.18.78.254:18788/healthz >/dev/null 2>&1 && break; sleep .1; done
"${admin[@]}" -fsS https://198.18.78.254:18788/healthz >/dev/null

suffix="$$"
net_a="pea$suffix"
net_b="peb$suffix"
cat >"$tmp/network-a.json" <<EOF
{"network":{"name":"$net_a","cidr":"10.90.0.0/16","default_policy":"deny","encryption":"wireguard"},"subnets":[{"name":"frontend","cidr":"10.90.1.0/24"}],"policies":[],"peering_policies":[{"name":"frontend-to-database","source_network":"$net_a","source_subnet":"frontend","destination_network":"$net_b","destination_subnet":"database","protocol":"tcp","ports":[18081,18083],"action":"allow"}]}
EOF
cat >"$tmp/network-b.json" <<EOF
{"network":{"name":"$net_b","cidr":"10.91.0.0/16","default_policy":"deny","encryption":"wireguard"},"subnets":[{"name":"database","cidr":"10.91.1.0/24"}],"policies":[],"peering_policies":[{"name":"frontend-to-database","source_network":"$net_a","source_subnet":"frontend","destination_network":"$net_b","destination_subnet":"database","protocol":"tcp","ports":[18081,18083],"action":"allow"}]}
EOF
headers="$tmp/headers"
"${admin[@]}" -fsS -D "$headers" -o /dev/null -H 'Content-Type: application/json' -d @"$tmp/network-a.json" "https://198.18.78.254:18788/v1/networks"
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$headers" | tail -1)"
"${admin[@]}" -fsS -D "$headers" -o /dev/null -H 'Content-Type: application/json' -d @"$tmp/network-b.json" "https://198.18.78.254:18788/v1/networks"
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$headers" | tail -1)"
"${admin[@]}" -fsS -D "$tmp/endpoint-a.h" -H "If-Match: $rev_a" -H 'Content-Type: application/json' -d '{"subnet":"frontend","name":"frontend"}' "https://198.18.78.254:18788/v1/networks/$net_a/endpoints" >"$tmp/endpoint-a.json"
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-a.h" | tail -1)"
addr_a="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-a.json")"
id_a="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-a.json")"
# Endpoint requests return an ETag; retain each network's revision separately.
"${admin[@]}" -fsS -D "$tmp/endpoint-b.h" -H "If-Match: $rev_b" -H 'Content-Type: application/json' -d '{"subnet":"database","name":"database"}' "https://198.18.78.254:18788/v1/networks/$net_b/endpoints" >"$tmp/endpoint-b.json"
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-b.h" | tail -1)"
addr_b="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-b.json")"
id_b="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-b.json")"
"${admin[@]}" -fsS -D "$tmp/endpoint-a-unselected.h" -H "If-Match: $rev_a" -H 'Content-Type: application/json' -d '{"subnet":"frontend","name":"frontend-unselected"}' "https://198.18.78.254:18788/v1/networks/$net_a/endpoints" >"$tmp/endpoint-a-unselected.json"
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-a-unselected.h" | tail -1)"
addr_a_unselected="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-a-unselected.json")"
id_a_unselected="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-a-unselected.json")"
"${admin[@]}" -fsS -D "$tmp/endpoint-b-unselected.h" -H "If-Match: $rev_b" -H 'Content-Type: application/json' -d '{"subnet":"database","name":"database-unselected"}' "https://198.18.78.254:18788/v1/networks/$net_b/endpoints" >"$tmp/endpoint-b-unselected.json"
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-b-unselected.h" | tail -1)"
addr_b_unselected="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-b-unselected.json")"
id_b_unselected="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-b-unselected.json")"
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$net_a" "$id_a" "$id_b" <<'PY'
import json,sys
for path in sys.argv[1:3]:
    data=json.load(open(path))
    policy=data['peering_policies'][0]
    policy['source_endpoint_id']=sys.argv[4]
    policy['destination_endpoint_id']=sys.argv[5]
    json.dump(data,open(path,'w'))
PY
selector_status="$("${admin[@]}" -sS -X POST -D "$tmp/network-a-selectors.h" -o "$tmp/network-a-selectors.json" -w '%{http_code}' -H "If-Match: $rev_a" -H 'Content-Type: application/json' -d @"$tmp/network-a.json" https://198.18.78.254:18788/v1/networks)"
[[ "$selector_status" == 202 ]] || { cat "$tmp/network-a-selectors.json" >&2; echo "network A selector update returned HTTP $selector_status" >&2; exit 1; }
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-a-selectors.h" | tail -1)"
selector_status="$("${admin[@]}" -sS -X POST -D "$tmp/network-b-selectors.h" -o "$tmp/network-b-selectors.json" -w '%{http_code}' -H "If-Match: $rev_b" -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks)"
[[ "$selector_status" == 202 ]] || { cat "$tmp/network-b-selectors.json" >&2; echo "network B selector update returned HTTP $selector_status" >&2; exit 1; }
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-b-selectors.h" | tail -1)"

enroll_peer() {
  local network="$1" identity="$2" pub="$3" address="$4"
  local issued secret
  issued="$("${admin[@]}" -fsS -H 'Content-Type: application/json' -d "{\"network\":\"$network\",\"identity\":\"$identity\",\"prefixes\":[\"$address/32\"],\"expiresInSeconds\":300}" https://198.18.78.254:18788/v1/identity/enrollments)"
  secret="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])' <<<"$issued")"
  "${admin[@]}" -fsS -H 'Content-Type: application/json' -d "{\"token\":\"$secret\",\"tunnelPublicKey\":\"$pub\"}" https://198.18.78.254:18788/v1/identity/enroll >/dev/null
}
enroll_peer "$net_a" peer-a "$(cat "$tmp/a.wg.pub")" "$addr_a"
enroll_peer "$net_b" peer-b "$(cat "$tmp/b.wg.pub")" "$addr_b"
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' -d '{"network":"'"$net_a"'","endpoint":"198.18.78.1:51830"}' https://198.18.78.254:18788/v1/identity/nodes/peer-a/endpoint >/dev/null
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' -d '{"network":"'"$net_b"'","endpoint":"198.18.78.2:51831"}' https://198.18.78.254:18788/v1/identity/nodes/peer-b/endpoint >/dev/null
for item in "peer-a:$net_a:peer-a.crt" "peer-b:$net_b:peer-b.crt"; do
  IFS=: read -r identity network certificate <<<"$item"
  fingerprint="$(openssl x509 -in "$tmp/$certificate" -outform DER | sha256sum | cut -d' ' -f1)"
  "${admin[@]}" -fsS -H 'Content-Type: application/json' -d "{\"network\":\"$network\",\"identity\":\"$identity\",\"fingerprint\":\"$fingerprint\"}" https://198.18.78.254:18788/v1/identity/agent-credentials >/dev/null
done
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' -d "{\"endpointIds\":[\"$id_a\",\"$id_a_unselected\"]}" "https://198.18.78.254:18788/v1/identity/networks/$net_a/nodes/peer-a/endpoints" >/dev/null
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' -d "{\"endpointIds\":[\"$id_b\",\"$id_b_unselected\"]}" "https://198.18.78.254:18788/v1/identity/networks/$net_b/nodes/peer-b/endpoints" >/dev/null

start_peer_agent() {
  local node="$1" network="$2" worker="$3" key="$4" tunnel="$5" port="$6" pidvar="$7"
  nsenter -t "$worker" -m -- "$target_bin_dir/vnet-agent" \
    --interval-ms 500 --remote-controller-url https://198.18.78.254:18788 --remote-controller-id peer-emulated \
    --remote-node "$node" --remote-network "$network" --remote-ca-certificate "$tmp/ca.crt" \
    --remote-client-certificate "$tmp/$node.crt" --remote-client-private-key "$tmp/$node.key" \
    --remote-wireguard-private-key "$key" --remote-tunnel-address "$tunnel/32" --remote-listen-port "$port" \
    --remote-accepted-state "$tmp/$node.accepted" --remote-max-lease-seconds 12 \
    >"$tmp/agent-${node#peer-}.log" 2>&1 &
  printf -v "$pidvar" '%s' "$!"
}
peer_status() { "${admin[@]}" -fsS "https://198.18.78.254:18788/v1/identity/networks/$2/nodes/$1/status"; }
wait_peer_applied() {
  local node="$1" network="$2"
  for _ in $(seq 1 100); do
    if peer_status "$node" "$network" | python3 -c 'import json,sys;x=json.load(sys.stdin);r=x.get("lastReport") or {};sys.exit(0 if x["freshness"]=="recent" and not x["publicationPending"] and r.get("status")=="applied" and r.get("appliedRevision")==x["desiredRevision"] else 1)' 2>/dev/null; then return; fi
    sleep .2
  done
  echo "$node did not report applied state for $network" >&2; return 1
}
wait_for_http() {
  local worker="$1" namespace="$2" address="$3" port="$4"
  for _ in $(seq 1 50); do
    if nsrun "$worker" ip netns exec "$namespace" curl -fsS --max-time 1 "http://$address:$port/" >/dev/null 2>&1; then
      return 0
    fi
    sleep .1
  done
  echo "workload HTTP did not recover from $namespace to $address:$port after applied policy" >&2
  echo "--- peer-a authority status ---" >&2
  peer_status peer-a "$net_a" | python3 -m json.tool >&2 || true
  echo "--- peer-b authority status ---" >&2
  peer_status peer-b "$net_b" | python3 -m json.tool >&2 || true
  return 1
}
start_peer_agent peer-a "$net_a" "$worker_a" "$tmp/a.wg.key" 172.31.2.1 51830 agent_a
wait_peer_applied peer-a "$net_a"
start_peer_agent peer-b "$net_b" "$worker_b" "$tmp/b.wg.key" 172.31.2.2 51831 agent_b
wait_peer_applied peer-b "$net_b"

find_epns() {
  local worker="$1" wanted="$2"
  nsrun "$worker" ip netns list | awk '{print $1}' | while read -r ns; do
    if nsrun "$worker" ip -n "$ns" -o -4 addr show dev eth0 2>/dev/null | grep -q " $wanted/"; then echo "$ns"; return; fi
  done
}
assert_endpoint_namespace() {
  local worker="$1" namespace="$2" address="$3" stage="$4"
  if ! nsrun "$worker" ip -n "$namespace" -o -4 addr show dev eth0 | grep -q " $address/"; then
    echo "endpoint namespace $namespace lost $address at stage: $stage" >&2
    nsrun "$worker" ip netns list >&2 || true
    nsrun "$worker" ip -n "$namespace" -d link show >&2 || true
    return 1
  fi
}
epns_a="$(find_epns "$worker_a" "$addr_a")"
epns_b="$(find_epns "$worker_b" "$addr_b")"
epns_a_unselected="$(find_epns "$worker_a" "$addr_a_unselected")"
epns_b_unselected="$(find_epns "$worker_b" "$addr_b_unselected")"
[[ -n "$epns_a" && -n "$epns_b" && -n "$epns_a_unselected" && -n "$epns_b_unselected" ]] || { echo "direct-peering workload namespaces were not created" >&2; exit 1; }
router_ns_a="$(nsrun "$worker_a" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')"
router_ns_b="$(nsrun "$worker_b" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')"
[[ -n "$router_ns_a" && -n "$router_ns_b" ]] || { echo "direct-peering router namespaces were not created" >&2; exit 1; }
conntrack_rows() {
  local worker="$1" router="$2"
  nsrun "$worker" ip netns exec "$router" conntrack -L -p tcp --orig-src "$addr_a" --orig-dst "$addr_b" 2>/dev/null \
    | grep -E 'dport=18083([[:space:]]|$)' || true
}
nsrun "$worker_b" ip netns exec "$epns_b" python3 -u -m http.server 18081 --bind "$addr_b" >"$tmp/http.log" 2>&1 & http_pid=$!
nsrun "$worker_a" ip netns exec "$epns_a" python3 -u -m http.server 18082 --bind "$addr_a" >"$tmp/http-a.log" 2>&1 & http_pid_a=$!
nsrun "$worker_b" ip netns exec "$epns_b_unselected" python3 -u -m http.server 18081 --bind "$addr_b_unselected" >"$tmp/http-b-unselected.log" 2>&1 & http_pid_b_unselected=$!
cat >"$tmp/echo_server.py" <<'PY'
import socket,sys,time
host,port,log=sys.argv[1],int(sys.argv[2]),sys.argv[3]
server=socket.socket(); server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); server.bind((host,port)); server.listen(4)
def read_exact(conn, size):
    data=bytearray()
    while len(data)<size:
        chunk=conn.recv(size-len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)
with open(log,"a",buffering=1) as out:
    while True:
        conn,_=server.accept()
        with conn:
            while True:
                data=read_exact(conn,4)
                if data is None: break
                seq=int.from_bytes(data,"big")
                out.write(f"{time.monotonic():.6f},{seq}\n")
                conn.sendall(data)
PY
cat >"$tmp/traffic_client.py" <<'PY'
import socket,sys,time
host,port,log,duration=sys.argv[1],int(sys.argv[2]),sys.argv[3],float(sys.argv[4])
def read_exact(conn, size):
    data=bytearray()
    while len(data)<size:
        chunk=conn.recv(size-len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)
sock=socket.create_connection((host,port),timeout=3); sock.settimeout(1.0)
deadline=time.monotonic()+duration; seq=0
with open(log,"a",buffering=1) as out:
    while time.monotonic()<deadline:
        payload=seq.to_bytes(4,"big"); ok=0
        try:
            sock.sendall(payload)
            response=read_exact(sock,4)
            ok=int(response==payload)
        except (OSError,TimeoutError):
            out.write(f"{time.monotonic():.6f},{seq},0\n")
            break
        out.write(f"{time.monotonic():.6f},{seq},{ok}\n")
        if not ok:
            break
        seq+=1; time.sleep(.025)
sock.close()
PY
nsrun "$worker_b" ip netns exec "$epns_b" python3 -u "$tmp/echo_server.py" "$addr_b" 18083 "$tmp/echo-server.log" >"$tmp/echo-server.log.stdout" 2>&1 & echo_pid=$!
for _ in $(seq 1 60); do nsrun "$worker_b" ip netns exec "$epns_b" curl -fsS --max-time 1 "http://$addr_b:18081/" >/dev/null 2>&1 && break; sleep .1; done
for _ in $(seq 1 60); do nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_a:18082/" >/dev/null 2>&1 && break; sleep .1; done

# One approval is only pending; both snapshots must remain without peer routes.
"${admin[@]}" -fsS -D "$tmp/peering-a-approval.h" -o /dev/null -X POST "https://198.18.78.254:18788/v1/networks/$net_a/peers/$net_b"
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-a-approval.h" | tail -1)"
rev_b="$(awk 'tolower($1)=="x-vnet-peer-etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-a-approval.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
if nsrun "$worker_a" ip netns exec "$epns_a" ip -4 route show | grep -q 'proto 243.*metric 4243'; then
  echo "pending peering installed a workload route" >&2; exit 1
fi
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18081/" >/dev/null 2>&1; then
  echo "pending peering passed workload traffic" >&2; exit 1
fi

# The second side approves. Each endpoint receives the direct remote subnet
# route, and each router applies its own copy of the matching policy.
"${admin[@]}" -fsS -D "$tmp/peering-b-approval.h" -o /dev/null -X POST "https://198.18.78.254:18788/v1/networks/$net_b/peers/$net_a"
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-b-approval.h" | tail -1)"
rev_a="$(awk 'tolower($1)=="x-vnet-peer-etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-b-approval.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
if ! nsrun "$worker_a" ip netns exec "$epns_a" ip -4 route show | grep -q '10.91.1.0/24.*proto 243.*metric 4243'; then
  echo "approved peering did not install the workload route; actual routes:" >&2
  nsrun "$worker_a" ip netns exec "$epns_a" ip -4 route show >&2
  exit 1
fi
wait_for_http "$worker_a" "$epns_a" "$addr_b" 18081
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b_unselected:18081/" >/dev/null 2>&1; then
  echo "endpoint selector allowed an unselected destination in the authorized subnet" >&2; exit 1
fi
if nsrun "$worker_a" ip netns exec "$epns_a_unselected" curl -fsS --max-time 1 "http://$addr_b:18081/" >/dev/null 2>&1; then
  echo "endpoint selector allowed an unselected source in the authorized subnet" >&2; exit 1
fi

# A same-name replacement keeps the workload address when the prior deletion
# has been acknowledged, but receives a new endpoint incarnation ID. The old
# selector must remain denied until both network policies select the new IDs.
kill "$http_pid" "$http_pid_a" 2>/dev/null || true
wait "$http_pid" "$http_pid_a" 2>/dev/null || true
http_pid=""; http_pid_a=""
kill "$echo_pid" 2>/dev/null || true
wait "$echo_pid" 2>/dev/null || true
echo_pid=""
old_addr_a="$addr_a"; old_addr_b="$addr_b"
old_id_a="$id_a"; old_id_b="$id_b"
# Remove the soon-to-be-deleted endpoint IDs from the active policy first.
# Publishing a policy that references a tombstoned ID leaves the overlay
# unhealthy and blocks the other peer's authority snapshot.
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$id_a_unselected" "$id_b_unselected" <<'PY'
import json,sys
for path,source,destination in ((sys.argv[1],sys.argv[3],sys.argv[4]),(sys.argv[2],sys.argv[3],sys.argv[4])):
    data=json.load(open(path)); policy=data['peering_policies'][0]
    policy['source_endpoint_id']=source
    policy['destination_endpoint_id']=destination
    json.dump(data,open(path,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/net-a-unselect.h" -o /dev/null -H "If-Match: $rev_a" \
  -H 'Content-Type: application/json' -d "@$tmp/network-a.json" https://198.18.78.254:18788/v1/networks
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/net-a-unselect.h" | tail -1)"
"${admin[@]}" -fsS -X POST -D "$tmp/net-b-unselect.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d "@$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/net-b-unselect.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
delete_and_ack_endpoint() {
  local network="$1" name="$2" node_a="$3" node_b="$4" response="$5" headers="$6"
  local code rev
  code="$("${admin[@]}" -sS -D "$headers" -o "$response" -w '%{http_code}' -X DELETE \
    -H "If-Match: $7" "https://198.18.78.254:18788/v1/networks/$network/endpoints/$name")"
  if [[ "$code" != 202 && "$code" != 503 ]]; then
    cat "$response" >&2; echo "endpoint deletion returned HTTP $code" >&2; return 1
  fi
  # Deletion is committed before authority publication. A transient 503 can
  # mean one agent rejected the first staged snapshot; wait for both agents to
  # apply the revision, then verify the tombstone was acknowledged and refresh
  # the network ETag before proceeding.
  wait_peer_applied "$node_a" "$net_a"; wait_peer_applied "$node_b" "$net_b"
  "${admin[@]}" -fsS "https://198.18.78.254:18788/v1/networks/$network/endpoints" \
    | python3 -c 'import json,sys; name=sys.argv[1]; items=json.load(sys.stdin)["items"]; sys.exit(1 if any(e["name"]==name for e in items) else 0)' "$name" || {
      echo "endpoint $network/$name remains after both agents reported the deletion revision" >&2; return 1;
    }
  rev="$("${admin[@]}" -fsS -D - -o /dev/null "https://198.18.78.254:18788/v1/networks/$network" \
    | awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' | tail -1)"
  [[ -n "$rev" ]] || { echo "could not refresh $network revision after endpoint deletion" >&2; return 1; }
  printf '%s' "$rev"
}
rev_a="$(delete_and_ack_endpoint "$net_a" frontend peer-a peer-b "$tmp/endpoint-a-delete.json" "$tmp/endpoint-a-delete.h" "$rev_a")"
rev_b="$(delete_and_ack_endpoint "$net_b" database peer-a peer-b "$tmp/endpoint-b-delete.json" "$tmp/endpoint-b-delete.h" "$rev_b")"
"${admin[@]}" -fsS -D "$tmp/endpoint-a-recreate.h" -H "If-Match: $rev_a" -H 'Content-Type: application/json' \
  -d '{"subnet":"frontend","name":"frontend"}' "https://198.18.78.254:18788/v1/networks/$net_a/endpoints" >"$tmp/endpoint-a-recreate.json"
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-a-recreate.h" | tail -1)"
addr_a="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-a-recreate.json")"
id_a="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-a-recreate.json")"
"${admin[@]}" -fsS -D "$tmp/endpoint-b-recreate.h" -H "If-Match: $rev_b" -H 'Content-Type: application/json' \
  -d '{"subnet":"database","name":"database"}' "https://198.18.78.254:18788/v1/networks/$net_b/endpoints" >"$tmp/endpoint-b-recreate.json"
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-b-recreate.h" | tail -1)"
addr_b="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-b-recreate.json")"
id_b="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-b-recreate.json")"
[[ "$id_a" != "$old_id_a" && "$id_b" != "$old_id_b" ]] || { echo "same-name endpoint recreation reused an endpoint ID" >&2; exit 1; }
[[ "$addr_a" == "$old_addr_a" && "$addr_b" == "$old_addr_b" ]] || {
  echo "same-name endpoint recreation did not reuse the acknowledged addresses: old=$old_addr_a,$old_addr_b new=$addr_a,$addr_b" >&2; exit 1;
}
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' \
  -d "{\"endpointIds\":[\"$id_a\",\"$id_a_unselected\"]}" \
  "https://198.18.78.254:18788/v1/identity/networks/$net_a/nodes/peer-a/endpoints" >/dev/null
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' \
  -d "{\"endpointIds\":[\"$id_b\",\"$id_b_unselected\"]}" \
  "https://198.18.78.254:18788/v1/identity/networks/$net_b/nodes/peer-b/endpoints" >/dev/null
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
epns_a="$(find_epns "$worker_a" "$addr_a")"
epns_b="$(find_epns "$worker_b" "$addr_b")"
[[ -n "$epns_a" && -n "$epns_b" ]] || { echo "same-name recreated endpoint namespaces were not created" >&2; exit 1; }
nsrun "$worker_b" ip netns exec "$epns_b" python3 -u -m http.server 18081 --bind "$addr_b" >"$tmp/http.log" 2>&1 & http_pid=$!
nsrun "$worker_a" ip netns exec "$epns_a" python3 -u -m http.server 18082 --bind "$addr_a" >"$tmp/http-a.log" 2>&1 & http_pid_a=$!
nsrun "$worker_b" ip netns exec "$epns_b" python3 -u "$tmp/echo_server.py" "$addr_b" 18083 "$tmp/echo-server.log" >"$tmp/echo-server.log.stdout" 2>&1 & echo_pid=$!
for _ in $(seq 1 60); do nsrun "$worker_b" ip netns exec "$epns_b" curl -fsS --max-time 1 "http://$addr_b:18081/" >/dev/null 2>&1 && break; sleep .1; done
for _ in $(seq 1 60); do nsrun "$worker_b" ip netns exec "$epns_b" python3 -c 'import socket,sys;s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=1);s.close()' "$addr_b" 18083 >/dev/null 2>&1 && break; sleep .1; done
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18081/" >/dev/null 2>&1; then
  echo "same-name endpoint replacement inherited the deleted endpoint's ID-scoped peering allow" >&2; exit 1
fi
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$id_a" "$id_b" <<'PY'
import json,sys
for path in sys.argv[1:3]:
    data=json.load(open(path)); policy=data['peering_policies'][0]
    policy['source_endpoint_id']=sys.argv[3]
    policy['destination_endpoint_id']=sys.argv[4]
    json.dump(data,open(path,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/network-a-reselect.h" -o /dev/null -H "If-Match: $rev_a" \
  -H 'Content-Type: application/json' -d @"$tmp/network-a.json" https://198.18.78.254:18788/v1/networks
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-a-reselect.h" | tail -1)"
"${admin[@]}" -fsS -X POST -D "$tmp/network-b-reselect.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-b-reselect.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
assert_endpoint_namespace "$worker_b" "$epns_b" "$addr_b" "initial allow policy applied"
# Start with zeroed counters so the following restored-traffic probe is visible
# separately from earlier peering traffic.
nsrun "$worker_a" ip netns exec "$router_ns_a" nft reset counters table inet vnet
nsrun "$worker_b" ip netns exec "$router_ns_b" nft reset counters table inet vnet
wait_for_http "$worker_a" "$epns_a" "$addr_b" 18081

if nsrun "$worker_b" ip netns exec "$epns_b" curl -fsS --max-time 1 "http://$addr_a:18082/" >/dev/null 2>&1; then
  echo "one-way peering policy unexpectedly allowed reverse initiation" >&2; exit 1
fi

# Keep a selected TCP flow active while both matching policies move the
# source selector to a different endpoint. The direct peering route remains
# installed; only the old endpoint authorization is withdrawn.
nsrun "$worker_a" ip netns exec "$epns_a" python3 -u "$tmp/traffic_client.py" "$addr_b" 18083 "$tmp/selector-removal.csv" 24 \
  >"$tmp/selector-removal-client.log" 2>&1 & traffic_pid=$!
for _ in $(seq 1 120); do
  if python3 - "$tmp/selector-removal.csv" <<'PY'
import csv,sys
try:
    with open(sys.argv[1]) as f: count=sum(1 for row in csv.reader(f) if len(row)==3 and row[2]=='1')
except FileNotFoundError: count=0
sys.exit(0 if count >= 5 else 1)
PY
  then break; fi
  sleep .1
done
python3 - "$tmp/selector-removal.csv" <<'PY'
import csv,sys
try:
    with open(sys.argv[1]) as f: count=sum(1 for row in csv.reader(f) if len(row)==3 and row[2]=='1')
except FileNotFoundError: count=0
if count < 5:
    print(f"selector-removal TCP flow did not establish ({count} successful packets)",file=sys.stderr)
    raise SystemExit(1)
PY
rows_a=""; rows_b=""
for _ in $(seq 1 40); do
  rows_a="$(conntrack_rows "$worker_a" "$router_ns_a")"
  rows_b="$(conntrack_rows "$worker_b" "$router_ns_b")"
  [[ -n "$rows_a" && -n "$rows_b" ]] && break
  sleep .05
done
[[ -n "$rows_a" && -n "$rows_b" ]] || {
  echo "selector-removal TCP flow was absent from a router conntrack table" >&2
  echo "router A: $rows_a" >&2; echo "router B: $rows_b" >&2; exit 1
}
kill -0 "$traffic_pid" 2>/dev/null || { echo "selector-removal TCP client exited before policy withdrawal" >&2; exit 1; }
python3 - "$tmp/selector-removal.csv" <<'PY'
import csv,sys
with open(sys.argv[1]) as f: rows=list(csv.reader(f))
if not rows or any(len(r)!=3 or r[2]!='1' for r in rows):
    print("selector-removal flow had already failed before policy withdrawal",file=sys.stderr)
    raise SystemExit(1)
PY
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$id_a_unselected" <<'PY'
import json,sys
for path in sys.argv[1:3]:
    data=json.load(open(path)); data['peering_policies'][0]['source_endpoint_id']=sys.argv[3]
    json.dump(data,open(path,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/source-selector-a.h" -o /dev/null -H "If-Match: $rev_a" \
  -H 'Content-Type: application/json' -d @"$tmp/network-a.json" https://198.18.78.254:18788/v1/networks
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/source-selector-a.h" | tail -1)"
"${admin[@]}" -fsS -X POST -D "$tmp/source-selector-b.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/source-selector-b.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
selector_withdrawal_ack="$(python3 -c 'import time; print(f"{time.monotonic():.6f}")')"
sleep .75
if ! python3 - "$tmp/selector-removal.csv" "$tmp/echo-server.log" "$selector_withdrawal_ack" <<'PY'
import csv,sys
client_path,server_path,ack=sys.argv[1],sys.argv[2],float(sys.argv[3]); cutoff=ack+.5
with open(client_path) as f: client=[r for r in csv.reader(f) if len(r)==3 and r[2]=='1' and float(r[0])>cutoff]
with open(server_path) as f: server=[r for r in csv.reader(f) if len(r)==2 and float(r[0])>cutoff]
if client or server:
    print(f"post-selector-ack successes={len(client)}, server receives={len(server)}",file=sys.stderr)
    raise SystemExit(1)
PY
then
  echo "selector removal left established TCP traffic alive after both agent acknowledgments" >&2; exit 1
fi
rows_a="$(conntrack_rows "$worker_a" "$router_ns_a")"
rows_b="$(conntrack_rows "$worker_b" "$router_ns_b")"
if [[ -n "$rows_a" || -n "$rows_b" ]]; then
  echo "selector removal left matching conntrack state" >&2
  echo "router A: $rows_a" >&2; echo "router B: $rows_b" >&2; exit 1
fi
kill "$traffic_pid" 2>/dev/null || true
wait "$traffic_pid" 2>/dev/null || true
traffic_pid=""
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$id_a" <<'PY'
import json,sys
for path in sys.argv[1:3]:
    data=json.load(open(path)); data['peering_policies'][0]['source_endpoint_id']=sys.argv[3]
    json.dump(data,open(path,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/source-selector-restore-a.h" -o /dev/null -H "If-Match: $rev_a" \
  -H 'Content-Type: application/json' -d @"$tmp/network-a.json" https://198.18.78.254:18788/v1/networks
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/source-selector-restore-a.h" | tail -1)"
"${admin[@]}" -fsS -X POST -D "$tmp/source-selector-restore-b.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/source-selector-restore-b.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
wait_for_http "$worker_a" "$epns_a" "$addr_b" 18081

# Endpoint addresses are immutable. Recreate the destination after an
# acknowledged deletion while a temporary endpoint holds the old address.
# The old address remains reachable at the network layer but must lose the
# endpoint-scoped allow as snapshots switch to the replacement ID/address.
kill "$http_pid" "$echo_pid" 2>/dev/null || true
wait "$http_pid" "$echo_pid" 2>/dev/null || true
http_pid=""; echo_pid=""
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$id_b_unselected" <<'PY'
import json,sys
for path in sys.argv[1:3]:
    data=json.load(open(path)); data['peering_policies'][0]['destination_endpoint_id']=sys.argv[3]
    json.dump(data,open(path,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/address-unselect-a.h" -o /dev/null -H "If-Match: $rev_a" \
  -H 'Content-Type: application/json' -d @"$tmp/network-a.json" https://198.18.78.254:18788/v1/networks
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/address-unselect-a.h" | tail -1)"
"${admin[@]}" -fsS -X POST -D "$tmp/address-unselect-b.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/address-unselect-b.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
rev_b="$(delete_and_ack_endpoint "$net_b" database peer-a peer-b "$tmp/endpoint-b-address-delete.json" "$tmp/endpoint-b-address-delete.h" "$rev_b")"
"${admin[@]}" -fsS -D "$tmp/endpoint-b-holder.h" -H "If-Match: $rev_b" -H 'Content-Type: application/json' \
  -d '{"subnet":"database","name":"database-old-address-holder"}' "https://198.18.78.254:18788/v1/networks/$net_b/endpoints" >"$tmp/endpoint-b-holder.json"
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-b-holder.h" | tail -1)"
addr_b_holder="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-b-holder.json")"
id_b_holder="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-b-holder.json")"
"${admin[@]}" -fsS -D "$tmp/endpoint-b-address-recreate.h" -H "If-Match: $rev_b" -H 'Content-Type: application/json' \
  -d '{"subnet":"database","name":"database"}' "https://198.18.78.254:18788/v1/networks/$net_b/endpoints" >"$tmp/endpoint-b-address-recreate.json"
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-b-address-recreate.h" | tail -1)"
old_addr_b_id="$id_b"; old_addr_b="$addr_b"
addr_b="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-b-address-recreate.json")"
id_b="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-b-address-recreate.json")"
[[ "$addr_b_holder" == "$old_addr_b" && "$addr_b" != "$old_addr_b" && "$id_b" != "$old_addr_b_id" ]] || {
  echo "destination replacement did not move to a new address/ID: old=$old_addr_b/$old_addr_b_id holder=$addr_b_holder new=$addr_b/$id_b" >&2; exit 1;
}
echo "destination address replacement: old=$old_addr_b held_by=$id_b_holder new=$addr_b id=$id_b"
"${admin[@]}" -fsS -X PUT -H 'Content-Type: application/json' \
  -d "{\"endpointIds\":[\"$id_b\",\"$id_b_unselected\",\"$id_b_holder\"]}" \
  "https://198.18.78.254:18788/v1/identity/networks/$net_b/nodes/peer-b/endpoints" >/dev/null
wait_peer_applied peer-b "$net_b"
epns_b="$(find_epns "$worker_b" "$addr_b")"
epns_b_holder="$(find_epns "$worker_b" "$addr_b_holder")"
[[ -n "$epns_b" && -n "$epns_b_holder" ]] || { echo "destination replacement or old-address holder namespace is absent" >&2; exit 1; }
nsrun "$worker_b" ip netns exec "$epns_b" python3 -u -m http.server 18081 --bind "$addr_b" >"$tmp/http.log" 2>&1 & http_pid=$!
nsrun "$worker_b" ip netns exec "$epns_b_holder" python3 -u -m http.server 18081 --bind "$addr_b_holder" >"$tmp/http-holder.log" 2>&1 & http_pid_holder=$!
for _ in $(seq 1 60); do
  nsrun "$worker_b" ip netns exec "$epns_b" curl -fsS --max-time 1 "http://$addr_b:18081/" >/dev/null 2>&1 && \
    nsrun "$worker_b" ip netns exec "$epns_b_holder" curl -fsS --max-time 1 "http://$addr_b_holder:18081/" >/dev/null 2>&1 && break
  sleep .1
done
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$id_b_holder" <<'PY'
import json,sys
for path in sys.argv[1:3]:
    data=json.load(open(path)); data['peering_policies'][0]['destination_endpoint_id']=sys.argv[3]
    json.dump(data,open(path,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/address-holder-select-a.h" -o /dev/null -H "If-Match: $rev_a" \
  -H 'Content-Type: application/json' -d @"$tmp/network-a.json" https://198.18.78.254:18788/v1/networks
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/address-holder-select-a.h" | tail -1)"
"${admin[@]}" -fsS -X POST -D "$tmp/address-holder-select-b.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/address-holder-select-b.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
echo "checking old address $old_addr_b with holder endpoint selected"
wait_for_http "$worker_a" "$epns_a" "$old_addr_b" 18081
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$id_b" <<'PY'
import json,sys
for path in sys.argv[1:3]:
    data=json.load(open(path)); data['peering_policies'][0]['destination_endpoint_id']=sys.argv[3]
    json.dump(data,open(path,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/address-reselect-a.h" -o /dev/null -H "If-Match: $rev_a" \
  -H 'Content-Type: application/json' -d @"$tmp/network-a.json" https://198.18.78.254:18788/v1/networks
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/address-reselect-a.h" | tail -1)"
"${admin[@]}" -fsS -X POST -D "$tmp/address-reselect-b.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/address-reselect-b.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
echo "checking old address $old_addr_b is denied and new address $addr_b is allowed"
assert_endpoint_namespace "$worker_b" "$epns_b" "$addr_b" "destination address changed and reselected"
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$old_addr_b:18081/" >/dev/null 2>&1; then
  echo "old destination address retained the endpoint-scoped peering allow" >&2; exit 1
fi
wait_for_http "$worker_a" "$epns_a" "$addr_b" 18081
nsrun "$worker_b" ip netns exec "$epns_b" python3 -u "$tmp/echo_server.py" "$addr_b" 18083 "$tmp/echo-server.log" >"$tmp/echo-server.log.stdout" 2>&1 & echo_pid=$!

# A destination-side deny must take effect on both routers after publication.
python3 - "$tmp/network-b.json" <<'PY'
import json,sys
p=sys.argv[1]; x=json.load(open(p)); x['peering_policies'][0]['action']='deny'; json.dump(x,open(p,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/net-b-deny.h" -o /dev/null -H "If-Match: $rev_b" -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/net-b-deny.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
assert_endpoint_namespace "$worker_b" "$epns_b" "$addr_b" "destination deny policy applied"
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18081/" >/dev/null 2>&1; then
  echo "destination-side deny did not block HTTP" >&2; exit 1
fi

# Restore the matched allow, then revoke the peering and check both traffic and
# the endpoint route are withdrawn before accepting the final state.
python3 - "$tmp/network-b.json" <<'PY'
import json,sys
p=sys.argv[1]; x=json.load(open(p)); x['peering_policies'][0]['action']='allow'; json.dump(x,open(p,'w'))
PY
"${admin[@]}" -fsS -X POST -D "$tmp/net-b-allow.h" -o /dev/null -H "If-Match: $rev_b" -H 'Content-Type: application/json' -d @"$tmp/network-b.json" https://198.18.78.254:18788/v1/networks
rev_b="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/net-b-allow.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
assert_endpoint_namespace "$worker_b" "$epns_b" "$addr_b" "destination allow policy restored"
wait_for_http "$worker_a" "$epns_a" "$addr_b" 18081

# Keep one TCP flow active across revocation and record application-level echo
# success, server receives, and conntrack state on both routers. The server
# accepts repeated connections so readiness checks cannot consume its slot.
nsrun "$worker_a" ip netns exec "$epns_a" python3 -u "$tmp/traffic_client.py" "$addr_b" 18083 "$tmp/traffic-client.csv" 24 \
  >"$tmp/traffic-client.log" 2>&1 & traffic_pid=$!
for _ in $(seq 1 120); do
  if python3 - "$tmp/traffic-client.csv" <<'PY'
import csv,sys
try:
    with open(sys.argv[1]) as f:
        count=sum(1 for row in csv.reader(f) if len(row)==3 and row[2]=='1')
except FileNotFoundError:
    count=0
sys.exit(0 if count >= 5 else 1)
PY
  then break; fi
  sleep .1
done
python3 - "$tmp/traffic-client.csv" <<'PY'
import csv,sys
try:
    with open(sys.argv[1]) as f:
        count=sum(1 for row in csv.reader(f) if len(row)==3 and row[2]=='1')
except FileNotFoundError:
    count=0
if count < 5:
    print(f"sustained echo flow did not establish before revocation ({count} successful packets)",file=sys.stderr)
    raise SystemExit(1)
PY
for _ in $(seq 1 40); do
  rows_a="$(conntrack_rows "$worker_a" "$router_ns_a")"
  rows_b="$(conntrack_rows "$worker_b" "$router_ns_b")"
  [[ -n "$rows_a" && -n "$rows_b" ]] && break
  sleep .05
done
[[ -n "$rows_a" && -n "$rows_b" ]] || {
  echo "active TCP flow was absent from one router's conntrack table before revoke" >&2
  echo "router A: $rows_a" >&2; echo "router B: $rows_b" >&2; exit 1
}

"${admin[@]}" -fsS -D "$tmp/peering-revoke.h" -o /dev/null -X DELETE "https://198.18.78.254:18788/v1/networks/$net_a/peers/$net_b"
rev_a="$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-revoke.h" | tail -1)"
rev_b="$(awk 'tolower($1)=="x-vnet-peer-etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-revoke.h" | tail -1)"
wait_peer_applied peer-a "$net_a"; wait_peer_applied peer-b "$net_b"
withdrawal_ack_time="$(python3 -c 'import time; print(f"{time.monotonic():.6f}")')"
sleep .75
if ! python3 - "$tmp/traffic-client.csv" "$tmp/echo-server.log" "$withdrawal_ack_time" <<'PY'
import csv,sys
client_path,server_path,ack= sys.argv[1],sys.argv[2],float(sys.argv[3])
cutoff=ack+.5
with open(client_path) as f:
    client=[row for row in csv.reader(f) if len(row)==3 and row[2]=='1' and float(row[0])>cutoff]
with open(server_path) as f:
    server=[row for row in csv.reader(f) if len(row)==2 and float(row[0])>cutoff]
if client or server:
    print(f"post-withdrawal echo acknowledgments={len(client)}, server receives={len(server)}",file=sys.stderr)
    sys.exit(1)
PY
then
  echo "workload packets continued succeeding after both agents acknowledged revocation" >&2; exit 1
fi
if nsrun "$worker_a" ip netns exec "$epns_a" ip -4 route show | grep -q 'proto 243.*metric 4243'; then
  echo "revoked peering left a workload route" >&2; exit 1
fi
if nsrun "$worker_b" ip netns exec "$epns_b" ip -4 route show | grep -q 'proto 243.*metric 4243'; then
  echo "revoked peering left a reverse workload route" >&2; exit 1
fi
rows_a="$(conntrack_rows "$worker_a" "$router_ns_a")"
rows_b="$(conntrack_rows "$worker_b" "$router_ns_b")"
if [[ -n "$rows_a" || -n "$rows_b" ]]; then
  echo "revoked peering left matching conntrack state" >&2
  echo "router A: $rows_a" >&2; echo "router B: $rows_b" >&2; exit 1
fi
if nsrun "$worker_a" ip netns exec "$epns_a" curl -fsS --max-time 1 "http://$addr_b:18081/" >/dev/null 2>&1; then
  echo "revoked peering passed workload traffic" >&2; exit 1
fi
kill "$traffic_pid" "$echo_pid" 2>/dev/null || true
wait "$traffic_pid" "$echo_pid" 2>/dev/null || true
traffic_pid=""; echo_pid=""

echo "direct peering emulation passed (pending approval, endpoint-scoped policy with same-subnet unselected hosts denied, same-name replacement and changed-address replacement denied until reselected, active selector and peering withdrawal after both-agent acknowledgment); physical multi-host acceptance remains pending"
