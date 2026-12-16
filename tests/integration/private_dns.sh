#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this integration test as root (it creates Linux network namespaces)" >&2
  exit 2
fi

bin="${1:-target/debug/vnet}"
tmp="$(mktemp -d)"
db="$tmp/vnet.db"
red="dnsred$$"
blue="dnsblue$$"
ipv6="dnsv6$$"
forward="dnsforward$$"
forward_mock_pid=""

cleanup() {
  local status=$?
  if [[ "$status" != 0 && -f "$tmp/upstream.log" ]]; then
    echo "DNS forwarding upstream log:" >&2
    cat "$tmp/upstream.log" >&2
    if [[ -n "${router:-}" ]] && ip netns list | awk '{print $1}' | grep -Fxq "$router"; then
      echo "DNS forwarding router loopback and routes:" >&2
      ip -n "$router" addr show dev lo >&2 || true
      ip -n "$router" route get 198.18.0.1 >&2 || true
      ip netns exec "$router" nft list ruleset >&2 || true
    fi
    if [[ -f "$tmp/forwarded-names" ]]; then
      echo "DNS forwarding upstream received:" >&2
      cat "$tmp/forwarded-names" >&2
    fi
  fi
  if [[ -n "$forward_mock_pid" ]]; then
    kill "$forward_mock_pid" >/dev/null 2>&1 || true
    wait "$forward_mock_pid" >/dev/null 2>&1 || true
  fi
  "$bin" --db "$db" network delete "$red" >/dev/null 2>&1 || true
  "$bin" --db "$db" network delete "$blue" >/dev/null 2>&1 || true
  "$bin" --db "$db" network delete "$ipv6" >/dev/null 2>&1 || true
  "$bin" --db "$db" network delete "$forward" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

write_config() {
  local network="$1"
  cat >"$tmp/$network.toml" <<EOF
[network]
name = "$network"
cidr = "10.252.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "workloads"
cidr = "10.252.1.0/24"

[dns]
enabled = true
domain = "test.vnet.internal"
EOF
  "$bin" --db "$db" apply "$tmp/$network.toml" >/dev/null
}

write_config "$red"
write_config "$blue"
"$bin" --db "$db" endpoint create "$red" workloads service >/dev/null
"$bin" --db "$db" endpoint create "$blue" workloads filler >/dev/null
"$bin" --db "$db" endpoint create "$blue" workloads service >/dev/null

red_answer="$("$bin" --db "$db" run --network "$red" --subnet workloads --name client -- getent ahostsv4 service.test.vnet.internal | awk 'NR == 1 { print $1 }')"
blue_answer="$("$bin" --db "$db" run --network "$blue" --subnet workloads --name client -- getent ahostsv4 service.test.vnet.internal | awk 'NR == 1 { print $1 }')"

if [[ "$red_answer" != "10.252.1.2" || "$blue_answer" != "10.252.1.3" ]]; then
  echo "private DNS did not preserve overlapping-network scope: red=$red_answer blue=$blue_answer" >&2
  exit 1
fi

# Run an explicit suffix forwarder inside a dedicated test network's router
# namespace. The documentation-range address is assigned only to that router;
# the upstream process listens on a different port from vNET DNS.
cat >"$tmp/$forward.toml" <<EOF
[network]
name = "$forward"
cidr = "10.254.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "workloads"
cidr = "10.254.1.0/24"

[dns]
enabled = true
domain = "test.vnet.internal"

[[dns.forwarding]]
zone = "example.net"
upstreams = ["198.18.0.1:5353"]
EOF
"$bin" --db "$db" apply "$tmp/$forward.toml" >/dev/null
"$bin" --db "$db" endpoint create "$forward" workloads client >/dev/null
router="$(python3 -c 'import hashlib,sys; n=sys.argv[1].encode(); print("vnet-r-" + hashlib.sha256(len(n).to_bytes(8,"big") + n).digest()[:8].hex())' "$forward")"
ip -n "$router" addr add 198.18.0.1/32 dev lo
cat >"$tmp/dns-upstream.py" <<'PY'
import socket, struct, sys, threading

hits = open(sys.argv[1], "a", buffering=1)
addr = ("198.18.0.1", 5353)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(addr)
tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp.bind(addr)
tcp.listen()
print("upstream ready", flush=True)

def answer(query):
    end = 12
    labels = []
    while query[end]:
        size = query[end]
        end += 1
        labels.append(query[end:end + size].decode("ascii"))
        end += size
    end += 1
    kind, klass = struct.unpack_from("!HH", query, end)
    name = ".".join(labels).lower()
    hits.write(name + "\n")
    if kind != 1 or klass != 1:
        raise ValueError((kind, klass))
    question_end = end + 4
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + bytes((203, 0, 113, 9))
    return query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + query[12:question_end] + record

def udp_loop():
    while True:
        packet, peer = udp.recvfrom(4096)
        udp.sendto(answer(packet), peer)

def read_exact(conn, length):
    data = b""
    while len(data) < length:
        part = conn.recv(length - len(data))
        if not part:
            raise EOFError("short DNS TCP frame")
        data += part
    return data

def handle_tcp(conn, peer):
    with conn:
        conn.settimeout(3)
        print("accepted tcp client", peer, flush=True)
        length = struct.unpack("!H", read_exact(conn, 2))[0]
        response = answer(read_exact(conn, length))
        conn.sendall(struct.pack("!H", len(response)) + response)

threading.Thread(target=udp_loop, daemon=True).start()
while True:
    conn, peer = tcp.accept()
    threading.Thread(target=handle_tcp, args=(conn, peer), daemon=True).start()
PY
ip netns exec "$router" python3 "$tmp/dns-upstream.py" "$tmp/forwarded-names" >"$tmp/upstream.log" 2>&1 &
forward_mock_pid=$!
sleep 0.2

cat >"$tmp/dns-forward-probe.py" <<'PY'
import ipaddress, socket, struct, sys

def query(name, transport):
    qname = b"".join(bytes((len(label),)) + label for label in name.rstrip(".").encode().split(b".")) + b"\0"
    packet = struct.pack("!HHHHHH", 0x4321, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    resolver = next(line.split()[1] for line in open("/etc/resolv.conf") if line.startswith("nameserver "))
    if transport == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(packet, (resolver, 53))
            return sock.recv(4096)
    with socket.create_connection((resolver, 53), timeout=3) as sock:
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        stream = sock.makefile("rb")
        return stream.read(struct.unpack("!H", stream.read(2))[0])

transports = ("udp",) if len(sys.argv) > 1 else ("udp", "udp", "tcp")
for transport in transports:
    response = query("www.example.net.", transport)
    ident, flags, questions, answers = struct.unpack_from("!4H", response)
    assert (ident, flags & 15, questions, answers) == (0x4321, 0, 1, 1), (transport, response)
    assert ipaddress.ip_address(response[-4:]) == ipaddress.ip_address("203.0.113.9")

private = query("missing.test.vnet.internal.", "udp")
_, flags, questions, answers = struct.unpack_from("!4H", private)
assert (flags & 15, questions, answers) == (3, 1, 0), private
assert flags & 0x0400, "private NXDOMAIN lost authoritative status"

unmatched = query("www.blocked.example.org.", "udp")
_, flags, questions, answers = struct.unpack_from("!4H", unmatched)
assert (flags & 15, questions, answers) == (5, 1, 0), unmatched
PY
"$bin" --db "$db" run --network "$forward" --subnet workloads --name probe -- python3 "$tmp/dns-forward-probe.py"
if [[ "$(wc -l <"$tmp/forwarded-names")" != 1 ]] || [[ "$(sort -u "$tmp/forwarded-names" | tr '\n' ' ')" != "www.example.net " ]]; then
  echo "DNS forwarding leaked a private or unmatched name upstream: $(cat "$tmp/forwarded-names")" >&2
  exit 1
fi

# A validated registry replacement must invalidate the owner-local forwarded
# answer cache before the replacement is acknowledged.
"$bin" --db "$db" endpoint create "$forward" workloads cache-bump >/dev/null
"$bin" --db "$db" run --network "$forward" --subnet workloads --name cache-replacement -- python3 "$tmp/dns-forward-probe.py" after-replacement
if [[ "$(wc -l <"$tmp/forwarded-names")" != 2 ]]; then
  echo "DNS registry replacement did not invalidate its forwarded answer cache" >&2
  exit 1
fi

# Exercise DNS-over-TCP from inside an endpoint namespace, including the
# two-byte DNS-over-TCP length prefix and the router's scoped DNS firewall rule.
tcp_answer="$("$bin" --db "$db" run --network "$red" --subnet workloads --name tcp-check -- python3 -c '
import ipaddress, socket, struct, sys
name = sys.argv[1].rstrip(".")
qname = b"".join(bytes((len(label),)) + label for label in name.encode("ascii").split(b".")) + b"\0"
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
resolver = next(line.split()[1] for line in open("/etc/resolv.conf") if line.startswith("nameserver "))
sock = socket.create_connection((resolver, 53), timeout=2)
sock.sendall(struct.pack("!H", len(query)) + query)
stream = sock.makefile("rb")
response = stream.read(struct.unpack("!H", stream.read(2))[0])
assert len(response) >= 12 and struct.unpack_from("!HHH", response, 2)[1:] == (1, 1)
assert struct.unpack_from("!H", response, 2)[0] & 15 == 0
print(ipaddress.ip_address(response[-4:]))
sock.close()
' service.test.vnet.internal)"
if [[ "$tcp_answer" != "10.252.1.2" ]]; then
  echo "private DNS TCP query returned an unexpected answer: $tcp_answer" >&2
  exit 1
fi

cat >"$tmp/$ipv6.toml" <<EOF
[network]
name = "$ipv6"
cidr = "fd00:252::/32"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "workloads"
cidr = "fd00:252:1::/64"

[dns]
enabled = true
domain = "test.vnet.internal"
EOF
"$bin" --db "$db" apply "$tmp/$ipv6.toml" >/dev/null
"$bin" --db "$db" endpoint create "$ipv6" workloads service >/dev/null
ipv6_answer="$("$bin" --db "$db" run --network "$ipv6" --subnet workloads --name client -- getent ahostsv6 service.test.vnet.internal | awk 'NR == 1 { print $1 }')"
if [[ "$ipv6_answer" != "fd00:252:1::1" ]]; then
  echo "private DNS did not return the IPv6 endpoint address: $ipv6_answer" >&2
  exit 1
fi

"$bin" --db "$db" endpoint delete "$red" service >/dev/null
if "$bin" --db "$db" run --network "$red" --subnet workloads --name stale-check -- getent ahostsv4 service.test.vnet.internal >/dev/null 2>&1; then
  echo "deleted endpoint still resolved through private DNS" >&2
  exit 1
fi

# Direct CLI deletion must release its exact tombstone for immediate recreation
# with the same name, even with no agent running.
"$bin" --db "$db" network delete "$red" >/dev/null
write_config "$red"
"$bin" --db "$db" status | awk -F '\t' -v name="$red" '
  $1 == name { found = ($2 == "desired=1" && $3 == "observed=1" && $4 == "applied=Some(1)" && $5 == "status=applied") }
  END { exit !found }
'

echo "private DNS integration passed (UDP/TCP, IPv4/IPv6 resolvers, suffix forwarding, private-zone isolation, lifecycle, overlapping-network scope)"
