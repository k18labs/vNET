#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this integration test as root (it creates Linux network namespaces)" >&2
  exit 2
fi

vnet_bin="${1:-target/debug/vnet}"
agent_bin="${2:-target/debug/vnet-agent}"
audit_group="${3:-1}"
tmp="$(mktemp -d)"
db="$tmp/vnet.db"
audit_db="$tmp/decisions.db"
network="audit$$"
network6="${network}v6"
agent_pid=""
server_pid=""
server6_pid=""
reply_server_pid=""
reply_client_pid=""
reply6_server_pid=""
reply6_client_pid=""
selected_server_pid=""
unmanaged_ns=""

cleanup() {
  if [[ -n "$unmanaged_ns" ]]; then ip netns delete "$unmanaged_ns" || true; fi
  if [[ -n "$selected_server_pid" ]]; then
    kill "$selected_server_pid" 2>/dev/null || true
    wait "$selected_server_pid" 2>/dev/null || true
  fi
  if [[ -n "$reply6_client_pid" ]]; then
    kill "$reply6_client_pid" 2>/dev/null || true
    wait "$reply6_client_pid" 2>/dev/null || true
  fi
  if [[ -n "$reply6_server_pid" ]]; then
    kill "$reply6_server_pid" 2>/dev/null || true
    wait "$reply6_server_pid" 2>/dev/null || true
  fi
  if [[ -n "$reply_client_pid" ]]; then
    kill "$reply_client_pid" 2>/dev/null || true
    wait "$reply_client_pid" 2>/dev/null || true
  fi
  if [[ -n "$reply_server_pid" ]]; then
    kill "$reply_server_pid" 2>/dev/null || true
    wait "$reply_server_pid" 2>/dev/null || true
  fi
  if [[ -n "$server6_pid" ]]; then
    kill "$server6_pid" 2>/dev/null || true
    wait "$server6_pid" 2>/dev/null || true
  fi
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [[ -n "$agent_pid" ]]; then
    kill "$agent_pid" 2>/dev/null || true
    wait "$agent_pid" 2>/dev/null || true
  fi
  "$vnet_bin" --db "$db" network delete "$network6" >/dev/null 2>&1 || true
  "$vnet_bin" --db "$db" network delete "$network" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cat >"$tmp/network.toml" <<EOF
[network]
name = "$network"
cidr = "10.247.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "client"
cidr = "10.247.1.0/24"

[[subnets]]
name = "server"
cidr = "10.247.2.0/24"

[[policies]]
name = "allow-audit-probe"
source = "client"
destination = "server"
protocol = "tcp"
ports = [18080]
action = "allow"

[[policies]]
name = "deny-audit-probe"
source = "client"
destination = "server"
protocol = "tcp"
ports = [18081]
action = "deny"

[[policies]]
name = "deny-unmanaged-probe"
source = "client"
destination = "server"
protocol = "udp"
ports = [18089]
action = "deny"
EOF

"$vnet_bin" --db "$db" apply "$tmp/network.toml" >/dev/null
"$vnet_bin" --db "$db" endpoint create "$network" client client >/dev/null
"$vnet_bin" --db "$db" endpoint create "$network" server server >/dev/null
client_ns="$("$vnet_bin" --db "$db" endpoint namespace "$network" client)"
server_ns="$("$vnet_bin" --db "$db" endpoint namespace "$network" server)"
"$agent_bin" --db "$db" --decision-audit-db "$audit_db" --decision-audit-group "$audit_group" --interval-ms 100 >"$tmp/agent.log" 2>&1 &
agent_pid=$!
router_ns=""
for _ in $(seq 1 200); do
  router_ns="$(ip netns list | awk '/^vnet-r-/ { print $1; exit }')"
  if [[ -n "$router_ns" ]] \
    && ip netns exec "$router_ns" nft list chain inet vnet forward >"$tmp/rules.txt" 2>/dev/null \
    && grep -Eq 'log .*group [0-9]+' "$tmp/rules.txt"; then
    break
  fi
  if ! kill -0 "$agent_pid" 2>/dev/null; then
    cat "$tmp/agent.log" >&2
    echo "decision-audit agent exited before enabling capture" >&2
    exit 1
  fi
  sleep 0.1
done
if ! grep -Eq 'log .*group [0-9]+' "$tmp/rules.txt"; then
  cat "$tmp/agent.log" >&2
  if [[ -n "$router_ns" ]]; then
    echo "discovered router namespace: $router_ns" >&2
    ip netns list >&2
    ip netns exec "$router_ns" nft list table inet vnet >&2 || true
  fi
  "$vnet_bin" --db "$db" status >&2 || true
  python3 - "$db" <<'PY' >&2 || true
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
    print("reconciliation detail:", db.execute("SELECT status,error FROM reconciliation_status").fetchall())
PY
  echo "agent did not install NFLOG policy decision rules" >&2
  exit 1
fi

server_ip="$(ip -j -n "$server_ns" address show dev eth0 | python3 -c 'import json,sys; d=json.load(sys.stdin)[0]; print(next(a["local"] for a in d["addr_info"] if a["family"] == "inet" and not a["local"].startswith("169.254.")))')"
client_ip="$(ip -j -n "$client_ns" address show dev eth0 | python3 -c 'import json,sys; d=json.load(sys.stdin)[0]; print(next(a["local"] for a in d["addr_info"] if a["family"] == "inet" and a["local"].startswith("10.247.1.")))')"
ip netns exec "$server_ns" python3 -u -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",18080)); s.listen(); [s.accept()[0].close() for _ in range(6)]; s.close()' >/dev/null 2>&1 &
server_pid=$!
allowed_flow=false
for _ in $(seq 1 100); do
  if ip netns exec "$client_ns" python3 - "$server_ip" <<'PY' >/dev/null 2>&1
import socket, sys
s=socket.create_connection((sys.argv[1],18080),timeout=.5)
s.close()
PY
  then
    allowed_flow=true
    break
  fi
  sleep 0.05
done
if [[ "$allowed_flow" != true ]]; then
  echo "allowed flow did not reach the endpoint listener (server=$server_ip client_ns=$client_ns server_ns=$server_ns router_ns=$router_ns)" >&2
  ip -n "$client_ns" address show >&2 || true
  ip -n "$client_ns" route show >&2 || true
  ip -n "$server_ns" address show >&2 || true
  kill -0 "$server_pid" 2>/dev/null || echo "server listener exited" >&2
  ip netns exec "$router_ns" nft list chain inet vnet forward >&2 || true
  cat "$tmp/agent.log" >&2
  exit 1
fi

for _ in $(seq 1 5); do
  ip netns exec "$client_ns" python3 - "$server_ip" >/dev/null 2>&1 <<'PY' || true
import socket, sys
s=socket.create_connection((sys.argv[1],18080),timeout=.5)
s.close()
PY
done

# An allowed SYN and an explicit-deny SYN each generate a first-flow event.
# Repeat denied first-flow probes with fresh source ports. NFLOG delivery is
# asynchronous, so a single dropped probe must not make this acceptance flaky.
for _ in $(seq 1 5); do
  for port in 18081 18082; do
    ip netns exec "$client_ns" python3 - "$server_ip" "$port" <<'PY' >/dev/null 2>&1 || true
import socket, sys
s=socket.socket(); s.settimeout(.3)
try: s.connect((sys.argv[1],int(sys.argv[2])))
except OSError: pass
s.close()
PY
    sleep 0.1
  done
done

# The source belongs to the client subnet, but neither its address nor its
# router ingress belongs to a workload. Use a distinct policy to identify
# its decision without storing a packet address or port.
ip netns add "${network}-unmanaged"
unmanaged_ns="${network}-unmanaged"
ip -n "$router_ns" link add audit-unmanaged type veth peer name eth0 netns "$unmanaged_ns"
ip -n "$router_ns" address add 10.247.1.100/31 dev audit-unmanaged
ip -n "$router_ns" link set audit-unmanaged up
ip -n "$unmanaged_ns" address add 10.247.1.101/31 dev eth0
ip -n "$unmanaged_ns" link set eth0 up
ip -n "$unmanaged_ns" route add "$server_ip/32" via 10.247.1.100
ip netns exec "$unmanaged_ns" python3 - "$server_ip" <<'PY'
import socket, sys, time
for _ in range(3):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(b"probe", (sys.argv[1], 18089))
    time.sleep(.1)
PY

# Give the workload a second source address and bind to it explicitly. The
# router's ingress anti-spoof rule must log the denial before dropping it.
ip -n "$client_ns" address add 10.247.1.99/24 dev eth0
for _ in $(seq 1 3); do
  ip netns exec "$client_ns" python3 - "$server_ip" <<'PY' >/dev/null 2>&1 || true
import socket, sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.247.1.99",0))
s.sendto(b"vnet anti-spoof probe",(sys.argv[1],18080))
s.close()
PY
  sleep 0.1
done

# Keep an allowed TCP flow established while an explicit deny is applied.
# The response packet must still be dropped and sampled as reply_denied.
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=""
reply_ready="$tmp/reply-ready"
reply_listening="$tmp/reply-listening"
reply_send="$tmp/reply-send"
ip netns exec "$server_ns" python3 -u - "$reply_listening" "$reply_ready" "$reply_send" <<'PY' >/dev/null 2>&1 &
import pathlib, socket, sys, time
listening, ready, send = map(pathlib.Path, sys.argv[1:])
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",18080)); s.listen(1)
listening.write_text("ready")
c,_=s.accept(); c.sendall(b"open")
ready.write_text("ready")
deadline=time.monotonic()+10
while not send.exists() and time.monotonic()<deadline: time.sleep(.01)
if send.exists():
    try: c.sendall(b"revoked")
    except OSError: pass
c.close(); s.close()
PY
reply_server_pid=$!
for _ in $(seq 1 100); do
  [[ -f "$reply_listening" ]] && break
  sleep 0.05
done
if [[ ! -f "$reply_listening" ]]; then
  echo "reply-deny server did not start listening" >&2
  exit 1
fi
ip netns exec "$client_ns" python3 -u - "$server_ip" "$client_ip" "$tmp/reply-client-ready" "$reply_send" <<'PY' >/dev/null 2>&1 &
import pathlib, socket, sys, time
server, client_ip = sys.argv[1], sys.argv[2]
ready, send = pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4])
s=socket.socket(); s.settimeout(2); s.bind((client_ip,0)); s.connect((server,18080))
assert s.recv(4)==b"open"
ready.write_text("ready")
deadline=time.monotonic()+8
while not send.exists() and time.monotonic()<deadline: time.sleep(.01)
try:
    s.recv(7)
except (TimeoutError, OSError):
    pass
s.close()
PY
reply_client_pid=$!
for _ in $(seq 1 100); do
  [[ -f "$reply_ready" && -f "$tmp/reply-client-ready" ]] && break
  sleep 0.05
done
if [[ ! -f "$reply_ready" || ! -f "$tmp/reply-client-ready" ]]; then
  echo "could not establish the flow used for reply-deny acceptance" >&2
  cat "$tmp/agent.log" >&2
  exit 1
fi
cp "$tmp/network.toml" "$tmp/network-revoked.toml"
cat >>"$tmp/network-revoked.toml" <<EOF

[[policies]]
name = "deny-established-audit-probe"
source = "client"
destination = "server"
protocol = "tcp"
ports = [18080]
action = "deny"
EOF
"$vnet_bin" --db "$db" apply "$tmp/network-revoked.toml" >/dev/null
for _ in $(seq 1 200); do
  if ip netns exec "$router_ns" nft list chain inet vnet forward 2>/dev/null \
    | grep 'reply_denied' >/dev/null; then
    break
  fi
  sleep 0.05
done
if ! ip netns exec "$router_ns" nft list chain inet vnet forward 2>/dev/null \
  | grep 'reply_denied' >/dev/null; then
  echo "agent did not install the rate-limited reply-deny observer" >&2
  ip netns exec "$router_ns" nft list chain inet vnet forward >&2 || true
  "$vnet_bin" --db "$db" status >&2 || true
  cat "$tmp/agent.log" >&2
  exit 1
fi
touch "$reply_send"
wait "$reply_client_pid"
reply_client_pid=""
wait "$reply_server_pid"
reply_server_pid=""

python3 - "$vnet_bin" "$db" "$audit_db" "$network" <<'PY'
import hashlib, json, sqlite3, subprocess, sys, time
vnet, db, audit, network = sys.argv[1:]
with sqlite3.connect(db) as conn:
    client_id = conn.execute("SELECT id FROM endpoints WHERE network=? AND name='client'", (network,)).fetchone()[0]
unmanaged_policy = hashlib.sha256(f"local|{network}|client|server|*|*|udp|18089|deny".encode()).hexdigest()[:32]
managed_deny = hashlib.sha256(f"local|{network}|client|server|*|*|tcp|18081|deny".encode()).hexdigest()[:32]
deadline=time.monotonic()+10
events=[]
while time.monotonic()<deadline:
    raw=subprocess.check_output([vnet,"--db",db,"--decision-audit-db",audit,"decision-audit","events","--limit","100"],text=True)
    events=json.loads(raw)["events"]
    if any(e["verdict"].lower()=="allow" and e["reason"].lower()=="policy" for e in events) \
       and any(e["verdict"].lower()=="deny" and e["policy_id"]==managed_deny for e in events) \
       and any(e["verdict"].lower()=="deny" and e["policy_id"]==unmanaged_policy for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="defaultdeny" for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="antispoof" for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="replydenied" for e in events):
        break
    time.sleep(.1)
if not events:
    status=subprocess.check_output([vnet,"--db",db,"--decision-audit-db",audit,"decision-audit","status"],text=True)
    print("collector status:",status,file=sys.stderr)
    print("router policy:",file=sys.stderr)
    subprocess.run(["ip","netns","exec",next(n for n in subprocess.check_output(["ip","netns","list"],text=True).splitlines() if n.startswith("vnet-r-")).split()[0],"nft","list","chain","inet","vnet","forward"],stdout=sys.stderr,stderr=sys.stderr)
    raise AssertionError("kernel NFLOG produced no SQLite decision events")
for event in events:
    assert event["network_id"] == network
    assert event["applied_revision"] is not None and event["applied_revision"] > 0
    assert len(event["enforcement_fingerprint"]) == 64
    reason = event["reason"].lower()
    assert event["direction"].lower() == ("ingress" if reason == "antispoof" else "forward")
    if reason == "antispoof" or (reason == "policy" and event["policy_id"] != unmanaged_policy):
        assert event["endpoint_id"] == client_id, event
        assert event["attribution"].lower() == "known"
    else:
        assert event["endpoint_id"] is None, event
        assert event["attribution"].lower() == "unknown"
assert "10.247." not in json.dumps(events), "event stored a packet address"
assert any(e["policy_id"]==unmanaged_policy and e["verdict"].lower()=="deny" and e["reason"].lower()=="policy" for e in events), "missing unmanaged subnet-source deny"
assert any(e["verdict"].lower()=="allow" and e["reason"].lower()=="policy" for e in events), "missing allowed-flow event"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="policy" and e["policy_id"]==managed_deny for e in events), "missing managed explicit-deny event"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="defaultdeny" for e in events), "missing terminal default-deny event"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="replydenied" for e in events), "missing established-flow reply-deny event"
if not any(e["verdict"].lower()=="deny" and e["reason"].lower()=="antispoof" and e["direction"].lower()=="ingress" for e in events):
    print("IPv4 decision events:", json.dumps(events, indent=2), file=sys.stderr)
    raise AssertionError("missing IPv4 ingress anti-spoof event")
health=json.loads(subprocess.check_output([vnet,"--db",db,"--decision-audit-db",audit,"decision-audit","status"],text=True))["collector"]
assert health["received"] >= 6, f"collector did not persist all six kernel NFLOG decisions: {health}"
PY

# Exercise one-sided source/destination selectors and ambiguous two-sided rules.
read -r selected_client selected_server < <(python3 - "$db" "$network" <<'PY'
import sqlite3,sys
db=sqlite3.connect(sys.argv[1])
print(*(db.execute("SELECT id FROM endpoints WHERE network=? AND name=?",(sys.argv[2],name)).fetchone()[0] for name in ("client","server")))
PY
)
cp "$tmp/network.toml" "$tmp/network-selected.toml"
cat >>"$tmp/network-selected.toml" <<EOF

[[policies]]
name = "selected-source"
source = "client"
destination = "server"
source_endpoint_id = "$selected_client"
protocol = "tcp"
ports = [18086]
action = "allow"

[[policies]]
name = "selected-destination"
source = "client"
destination = "server"
destination_endpoint_id = "$selected_server"
protocol = "tcp"
ports = [18087]
action = "deny"

[[policies]]
name = "selected-both"
source = "client"
destination = "server"
source_endpoint_id = "$selected_client"
destination_endpoint_id = "$selected_server"
protocol = "tcp"
ports = [18088]
action = "allow"
EOF
"$vnet_bin" --db "$db" apply "$tmp/network-selected.toml" >/dev/null
ip netns exec "$server_ns" python3 -u - "$tmp/selected-listening" <<'PY' >/dev/null 2>&1 &
import pathlib,select,socket,sys
listeners=[]
for port in (18086,18087,18088):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",port)); s.listen(); listeners.append(s)
pathlib.Path(sys.argv[1]).touch()
while True:
    ready,_,_=select.select(listeners,[],[],30)
    if not ready: raise SystemExit("selected flow listener timed out")
    for s in ready: s.accept()[0].close()
PY
selected_server_pid=$!
for _ in $(seq 1 200); do
  selected_rules="$(ip netns exec "$router_ns" nft list chain inet vnet forward 2>/dev/null || true)"
  if [[ -f "$tmp/selected-listening" ]] && grep '18086' <<<"$selected_rules" | grep -F ":$selected_client\"" >/dev/null; then break; fi
  sleep 0.05
done
[[ -f "$tmp/selected-listening" ]] || { echo "selected-flow listener did not start" >&2; exit 1; }
grep '18086' <<<"$selected_rules" | grep -F ":$selected_client\"" >/dev/null || { echo "selected-flow capture did not become ready" >&2; exit 1; }
for _ in $(seq 1 3); do
  ip netns exec "$client_ns" python3 - "$server_ip" <<'PY'
import socket,sys
for port in (18086,18087,18088):
    with socket.socket() as s:
        s.settimeout(.5)
        try: s.connect((sys.argv[1],port))
        except TimeoutError:
            assert port==18087, f"allowed selected flow {port} timed out"
        else:
            assert port!=18087, "destination-selected denied flow passed"
PY
done
python3 - "$vnet_bin" "$db" "$audit_db" "$network" "$selected_client" "$selected_server" <<'PY'
import json,sqlite3,subprocess,sys,time
vnet,db,audit,network,client,server=sys.argv[1:]
with sqlite3.connect(db) as conn: generation=conn.execute("SELECT revision FROM networks WHERE name=?",(network,)).fetchone()[0]
deadline=time.monotonic()+10
while True:
    events=json.loads(subprocess.check_output([vnet,"--decision-audit-db",audit,"decision-audit","events","--limit","100"],text=True))["events"]
    events=[e for e in events if e["network_id"]==network and e["applied_revision"]==generation and e["reason"].lower()=="policy"]
    source=any(e["verdict"].lower()=="allow" and e["endpoint_id"]==client and e["attribution"].lower()=="known" for e in events)
    destination=any(e["verdict"].lower()=="deny" and e["endpoint_id"]==server and e["attribution"].lower()=="known" for e in events)
    ambiguous=any(e["verdict"].lower()=="allow" and e["endpoint_id"] is None and e["attribution"].lower()=="unknown" for e in events)
    if source and destination and ambiguous: break
    if time.monotonic()>deadline: raise AssertionError(f"missing selected-source/destination/ambiguous decisions: {events}")
    time.sleep(.1)
assert "10.247." not in json.dumps(events)
assert all(len(e["enforcement_fingerprint"])==64 for e in events)
PY
kill "$selected_server_pid"
wait "$selected_server_pid" 2>/dev/null || true
selected_server_pid=""

# Exercise the same capture lifecycle on a separate IPv6-only network. vNET's
# network model has one address family per network, so this creates a second
# network while reusing the resident agent and independent decision store.
routers_before6="$(ip netns list | awk '/^vnet-r-/ { print $1 }' | sort)"
cat >"$tmp/network6.toml" <<EOF
[network]
name = "$network6"
cidr = "fd10:247::/32"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "client"
cidr = "fd10:247:1::/64"

[[subnets]]
name = "server"
cidr = "fd10:247:2::/64"

[[policies]]
name = "allow-audit-probe"
source = "client"
destination = "server"
protocol = "tcp"
ports = [18083]
action = "allow"

[[policies]]
name = "deny-audit-probe"
source = "client"
destination = "server"
protocol = "tcp"
ports = [18084]
action = "deny"
EOF

"$vnet_bin" --db "$db" apply "$tmp/network6.toml" >/dev/null
"$vnet_bin" --db "$db" endpoint create "$network6" client client6 >/dev/null
"$vnet_bin" --db "$db" endpoint create "$network6" server server6 >/dev/null
network6_initial_generation="$(python3 - "$db" "$network6" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    print(db.execute("SELECT revision FROM networks WHERE name=?", (sys.argv[2],)).fetchone()[0])
PY
)"
client6_ns="$("$vnet_bin" --db "$db" endpoint namespace "$network6" client6)"
server6_ns="$("$vnet_bin" --db "$db" endpoint namespace "$network6" server6)"
router6_ns="$(comm -13 <(printf '%s\n' "$routers_before6") \
  <(ip netns list | awk '/^vnet-r-/ { print $1 }' | sort))"
if [[ -z "$router6_ns" || "$router6_ns" == *$'\n'* ]]; then
  echo "expected one new IPv6 router namespace, found: $router6_ns" >&2
  exit 1
fi
for _ in $(seq 1 200); do
  rules6="$(ip netns exec "$router6_ns" nft list chain inet vnet forward 2>/dev/null || true)"
  if grep -Eq 'log .*group [0-9]+' <<<"$rules6"; then
    break
  fi
  kill -0 "$agent_pid" 2>/dev/null || break
  sleep 0.1
done
if ! grep -Eq 'log .*group [0-9]+' <<<"$rules6"; then
  cat "$tmp/agent.log" >&2
  printf '%s\n' "$rules6" >&2
  echo "agent did not install IPv6 NFLOG policy rules" >&2
  exit 1
fi

server6_ip="$(ip -6 -j -n "$server6_ns" address show dev eth0 | python3 -c 'import json,sys; d=json.load(sys.stdin)[0]; print(next(a["local"] for a in d["addr_info"] if a["family"] == "inet6" and not a["local"].startswith("fe80:")))')"
ip netns exec "$server6_ns" python3 -u -c 'import socket; s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1); s.bind(("::",18083)); s.listen(); [s.accept()[0].close() for _ in range(6)]; s.close()' >/dev/null 2>&1 &
server6_pid=$!
allowed6_flow=false
for _ in $(seq 1 100); do
  if ip netns exec "$client6_ns" python3 - "$server6_ip" <<'PY' >/dev/null 2>&1
import socket, sys
s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)
s.settimeout(.5)
s.connect((sys.argv[1],18083))
s.close()
PY
  then
    allowed6_flow=true
    break
  fi
  sleep 0.05
done
if [[ "$allowed6_flow" != true ]]; then
  echo "allowed IPv6 flow did not reach the endpoint listener (server=$server6_ip client_ns=$client6_ns server_ns=$server6_ns router_ns=$router6_ns)" >&2
  ip -6 -n "$client6_ns" address show >&2 || true
  ip -6 -n "$client6_ns" route show >&2 || true
  ip -6 -n "$server6_ns" address show >&2 || true
  ip netns exec "$router6_ns" nft list chain inet vnet forward >&2 || true
  cat "$tmp/agent.log" >&2
  exit 1
fi

# Keep an allowed IPv6 TCP flow open while an explicit deny is applied. The
# established reply must be blocked and sampled at the newly installed revision.
kill "$server6_pid" 2>/dev/null || true
wait "$server6_pid" 2>/dev/null || true
server6_pid=""
reply6_ready="$tmp/reply6-ready"
reply6_listening="$tmp/reply6-listening"
reply6_send="$tmp/reply6-send"
reply6_attempted="$tmp/reply6-attempted"
ip netns exec "$server6_ns" python3 -u - "$reply6_listening" "$reply6_ready" "$reply6_send" "$reply6_attempted" <<'PY' >/dev/null 2>&1 &
import pathlib, socket, sys, time
listening, ready, send, attempted = map(pathlib.Path, sys.argv[1:])
s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1); s.bind(("::",18083)); s.listen(1)
listening.write_text("ready")
c,_=s.accept(); c.sendall(b"open"); ready.write_text("ready")
deadline=time.monotonic()+60
while not send.exists() and time.monotonic()<deadline: time.sleep(.01)
if not send.exists(): raise SystemExit("timed out waiting for IPv6 policy revocation")
c.sendall(b"revoked")
attempted.write_text("sent")
c.close(); s.close()
PY
reply6_server_pid=$!
for _ in $(seq 1 100); do
  [[ -f "$reply6_listening" ]] && break
  sleep 0.05
done
[[ -f "$reply6_listening" ]] || { echo "IPv6 reply-deny server did not start listening" >&2; exit 1; }
ip netns exec "$client6_ns" python3 -u - "$server6_ip" "$tmp/reply6-client-ready" "$reply6_send" "$reply6_attempted" <<'PY' >/dev/null 2>&1 &
import pathlib, socket, sys, time
server, ready, send, attempted = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4])
s=socket.socket(socket.AF_INET6); s.settimeout(2); s.connect((server,18083))
received=bytearray()
while len(received)<4:
    chunk=s.recv(4-len(received))
    if not chunk: raise SystemExit("IPv6 reply-deny server closed before opening the flow")
    received.extend(chunk)
assert received==b"open", received
ready.write_text("ready")
deadline=time.monotonic()+60
while not send.exists() and time.monotonic()<deadline: time.sleep(.01)
if not send.exists(): raise SystemExit("timed out waiting for IPv6 policy revocation")
deadline=time.monotonic()+30
while not attempted.exists() and time.monotonic()<deadline: time.sleep(.01)
if not attempted.exists(): raise SystemExit("IPv6 reply-deny server did not submit the response")
try:
    s.settimeout(2); s.recv(7)
except (TimeoutError, OSError):
    pass
else:
    raise SystemExit("IPv6 established response passed after explicit deny")
s.close()
PY
reply6_client_pid=$!
for _ in $(seq 1 100); do
  [[ -f "$reply6_ready" && -f "$tmp/reply6-client-ready" ]] && break
  sleep 0.05
done
if [[ ! -f "$reply6_ready" || ! -f "$tmp/reply6-client-ready" ]]; then
  echo "could not establish the flow used for IPv6 reply-deny acceptance" >&2
  cat "$tmp/agent.log" >&2
  exit 1
fi
cp "$tmp/network6.toml" "$tmp/network6-revoked.toml"
reply6_endpoint_id="$(python3 -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("SELECT id FROM endpoints WHERE network=? AND name=?",(sys.argv[2],"client6")).fetchone()[0])' "$db" "$network6")"
cat >>"$tmp/network6-revoked.toml" <<EOF

[[policies]]
name = "deny-established-audit-probe"
source = "client"
destination = "server"
source_endpoint_id = "$reply6_endpoint_id"
protocol = "tcp"
ports = [18083]
action = "deny"
EOF
"$vnet_bin" --db "$db" apply "$tmp/network6-revoked.toml" >/dev/null
reply6_generation="$(python3 - "$db" "$network6" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    print(db.execute("SELECT revision FROM networks WHERE name=?", (sys.argv[2],)).fetchone()[0])
PY
)"
(( reply6_generation > network6_initial_generation )) || { echo "IPv6 deny policy did not advance the applied revision" >&2; exit 1; }
for _ in $(seq 1 200); do
  if ip netns exec "$router6_ns" nft list chain inet vnet forward 2>/dev/null | grep 'reply_denied' | grep -F '18083' >/dev/null; then
    break
  fi
  sleep 0.05
done
if ! ip netns exec "$router6_ns" nft list chain inet vnet forward 2>/dev/null | grep 'reply_denied' | grep -F '18083' >/dev/null; then
  echo "agent did not install the IPv6 rate-limited reply-deny observer" >&2
  ip netns exec "$router6_ns" nft list chain inet vnet forward >&2 || true
  cat "$tmp/agent.log" >&2
  exit 1
fi
touch "$reply6_send"
wait "$reply6_client_pid"
reply6_client_pid=""
wait "$reply6_server_pid"
reply6_server_pid=""
[[ -f "$reply6_attempted" ]] || { echo "IPv6 reply-deny server did not send its post-revocation response" >&2; exit 1; }

ip -6 -n "$client6_ns" address add fd10:247:1::99/64 dev eth0
for _ in $(seq 1 100); do
  spoof_address6="$(ip -6 -n "$client6_ns" -o address show dev eth0 | grep -F 'fd10:247:1::99/64' || true)"
  if [[ -n "$spoof_address6" && "$spoof_address6" != *tentative* && "$spoof_address6" != *dadfailed* ]]; then
    break
  fi
  sleep 0.05
done
if [[ -z "$spoof_address6" || "$spoof_address6" == *tentative* || "$spoof_address6" == *dadfailed* ]]; then
  echo "secondary IPv6 anti-spoof source did not become usable: ${spoof_address6:-missing}" >&2
  exit 1
fi
for _ in $(seq 1 5); do
  ip netns exec "$client6_ns" python3 - "$server6_ip" >/dev/null 2>&1 <<'PY' || true
import socket, sys
s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)
s.settimeout(.5)
s.connect((sys.argv[1],18083))
s.close()
PY
done

for _ in $(seq 1 3); do
  ip netns exec "$client6_ns" python3 - "$server6_ip" <<'PY' >/dev/null 2>&1 || true
import socket, sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.bind(("fd10:247:1::99",0))
s.sendto(b"vnet anti-spoof probe",(sys.argv[1],18083))
s.close()
PY
  sleep 0.1
done

for _ in $(seq 1 5); do
  for port in 18084 18085; do
    ip netns exec "$client6_ns" python3 - "$server6_ip" "$port" <<'PY' >/dev/null 2>&1 || true
import socket, sys
s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)
s.settimeout(.3)
try: s.connect((sys.argv[1],int(sys.argv[2])))
except OSError: pass
s.close()
PY
    sleep 0.1
  done
done

python3 - "$vnet_bin" "$db" "$audit_db" "$network6" "$network6_initial_generation" "$reply6_generation" <<'PY'
import hashlib, json, sqlite3, subprocess, sys, time
vnet, db, audit, network = sys.argv[1:5]
initial_generation, reply_generation = map(int, sys.argv[5:7])
with sqlite3.connect(db) as conn:
    generation = conn.execute("SELECT revision FROM networks WHERE name=?", (network,)).fetchone()[0]
    client_id = conn.execute("SELECT id FROM endpoints WHERE network=? AND name='client6'", (network,)).fetchone()[0]
assert generation == reply_generation, f"unexpected final IPv6 policy revision: {generation} != {reply_generation}"
assert reply_generation > initial_generation, "IPv6 reply-deny revision did not advance"
subnet_deny = hashlib.sha256(f"local|{network}|client|server|*|*|tcp|18084|deny".encode()).hexdigest()[:32]
deadline=time.monotonic()+10
events=[]
while time.monotonic()<deadline:
    raw=subprocess.check_output([vnet,"--db",db,"--decision-audit-db",audit,"decision-audit","events","--limit","100"],text=True)
    events=[event for event in json.loads(raw)["events"] if event["network_id"] == network]
    if any(e["verdict"].lower()=="allow" and e["reason"].lower()=="policy" for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="policy" and e["policy_id"]==subnet_deny for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="defaultdeny" for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="antispoof" for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="replydenied" and e["applied_revision"]==reply_generation for e in events):
        break
    time.sleep(.1)
assert events, "kernel NFLOG produced no IPv6 SQLite decision events"
for event in events:
    assert event["applied_revision"] in (initial_generation, reply_generation)
    assert len(event["enforcement_fingerprint"]) == 64
    if event["reason"].lower() in ("policy", "antispoof", "replydenied"):
        assert event["endpoint_id"] == client_id, event
        assert event["attribution"].lower() == "known", event
    else:
        assert event["endpoint_id"] is None, event
        assert event["attribution"].lower() == "unknown", event
assert any(e["verdict"].lower()=="allow" and e["reason"].lower()=="policy" and e["applied_revision"]==initial_generation for e in events), "missing IPv6 allowed-flow event at the initial generation"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="policy" and e["policy_id"]==subnet_deny for e in events), "missing IPv6 subnet-scoped explicit-deny event"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="defaultdeny" for e in events), "missing IPv6 terminal default-deny event"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="antispoof" and e["direction"].lower()=="ingress" for e in events), "missing IPv6 ingress anti-spoof event"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="replydenied" and e["applied_revision"]==reply_generation for e in events), "missing IPv6 established-flow reply-deny event at the new generation"
assert all("fd10:247:" not in str(event) for event in events), "IPv6 event stored the spoofed source address"
PY

kill "$agent_pid"
wait "$agent_pid" 2>/dev/null || true
agent_pid=""
if ip netns exec "$router_ns" nft list chain inet vnet forward | grep -Eq 'log .*group [0-9]+'; then
  echo "orderly agent shutdown left decision capture rules installed" >&2
  exit 1
fi
if ip netns exec "$router6_ns" nft list chain inet vnet forward | grep -Eq 'log .*group [0-9]+'; then
  echo "orderly agent shutdown left IPv6 decision capture rules installed" >&2
  exit 1
fi
echo "privileged decision-audit integration passed (kernel NFLOG, IPv4/IPv6 allow/deny/anti-spoof/reply-deny, privacy, applied generation, orderly cleanup)"
