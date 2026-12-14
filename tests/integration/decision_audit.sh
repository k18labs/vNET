#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this integration test as root (it creates Linux network namespaces)" >&2
  exit 2
fi

vnet_bin="${1:-target/debug/vnet}"
agent_bin="${2:-target/debug/vnet-agent}"
tmp="$(mktemp -d)"
db="$tmp/vnet.db"
audit_db="$tmp/decisions.db"
network="audit$$"
agent_pid=""
server_pid=""

cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [[ -n "$agent_pid" ]]; then
    kill "$agent_pid" 2>/dev/null || true
    wait "$agent_pid" 2>/dev/null || true
  fi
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
EOF

"$vnet_bin" --db "$db" apply "$tmp/network.toml" >/dev/null
"$vnet_bin" --db "$db" endpoint create "$network" client client >/dev/null
"$vnet_bin" --db "$db" endpoint create "$network" server server >/dev/null
client_ns="$("$vnet_bin" --db "$db" endpoint namespace "$network" client)"
server_ns="$("$vnet_bin" --db "$db" endpoint namespace "$network" server)"
"$agent_bin" --db "$db" --decision-audit-db "$audit_db" --interval-ms 100 >"$tmp/agent.log" 2>&1 &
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
ip netns exec "$server_ns" python3 -u -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",18080)); s.listen(); c,_=s.accept(); c.close(); s.close()' >/dev/null 2>&1 &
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

# An allowed SYN and an explicit-deny SYN each generate a first-flow event.
ip netns exec "$client_ns" python3 - "$server_ip" <<'PY' >/dev/null 2>&1 || true
import socket, sys
s=socket.socket(); s.settimeout(.3)
try: s.connect((sys.argv[1],18081))
except OSError: pass
s.close()
PY
# The default-deny path is also observable on an otherwise unused port.
ip netns exec "$client_ns" python3 - "$server_ip" <<'PY' >/dev/null 2>&1 || true
import socket, sys
s=socket.socket(); s.settimeout(.3)
try: s.connect((sys.argv[1],18082))
except OSError: pass
s.close()
PY

python3 - "$vnet_bin" "$db" "$audit_db" "$network" <<'PY'
import json, subprocess, sys, time
vnet, db, audit, network = sys.argv[1:]
deadline=time.monotonic()+10
events=[]
while time.monotonic()<deadline:
    raw=subprocess.check_output([vnet,"--db",db,"--decision-audit-db",audit,"decision-audit","events","--limit","100"],text=True)
    events=json.loads(raw)["events"]
    if any(e["verdict"].lower()=="allow" and e["reason"].lower()=="policy" for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="policy" for e in events) \
       and any(e["verdict"].lower()=="deny" and e["reason"].lower()=="defaultdeny" for e in events):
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
    assert event["direction"].lower() == "forward"
assert any(e["verdict"].lower()=="allow" and e["reason"].lower()=="policy" for e in events), "missing allowed-flow event"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="policy" for e in events), "missing explicit-deny event"
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="defaultdeny" for e in events), "missing terminal default-deny event"
health=json.loads(subprocess.check_output([vnet,"--db",db,"--decision-audit-db",audit,"decision-audit","status"],text=True))["collector"]
assert health["received"] >= 3, f"collector did not persist all three kernel NFLOG decisions: {health}"
PY

kill "$agent_pid"
wait "$agent_pid" 2>/dev/null || true
agent_pid=""
if ip netns exec "$router_ns" nft list chain inet vnet forward | grep -Eq 'log .*group [0-9]+'; then
  echo "orderly agent shutdown left decision capture rules installed" >&2
  exit 1
fi
echo "privileged decision-audit integration passed (kernel NFLOG, SQLite, applied generation, allow/deny, orderly cleanup)"
