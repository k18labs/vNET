#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this manual integration as root (it creates Linux network namespaces)" >&2
  exit 2
fi

bin="${1:-target/debug/vnet}"
resolver="${VNET_DNSSEC_TEST_RESOLVER:-1.1.1.1}"
tmp="$(mktemp -d)"
db="$tmp/vnet.db"
network="dnssec-public-$$"
network6="dnssec6-public-$$"
host_link="dph$$"
router_link="dpr$$"
host_link6="dh6$$"
router_link6="dr6$$"
proxy_pids=()
router=""
router6=""

cleanup() {
  local status=$?
  for pid in "${proxy_pids[@]}"; do
    kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  done
  "$bin" --db "$db" endpoint delete "$network" client >/dev/null 2>&1 || true
  "$bin" --db "$db" network delete "$network" >/dev/null 2>&1 || true
  "$bin" --db "$db" endpoint delete "$network6" client >/dev/null 2>&1 || true
  "$bin" --db "$db" network delete "$network6" >/dev/null 2>&1 || true
  ip link del "$host_link" >/dev/null 2>&1 || true
  ip link del "$host_link6" >/dev/null 2>&1 || true
  if [[ "$status" != 0 && -f "$tmp/upstream.log" ]]; then
    echo "DNSSEC public resolver relay query types:" >&2
    cat "$tmp/upstream.log" >&2
    if [[ -n "$router" ]] && ip netns list | awk '{print $1}' | grep -Fxq "$router"; then
      echo "DNSSEC router link and routes:" >&2
      ip -n "$router" addr show dev "$router_link" >&2 || true
      ip -n "$router" route >&2 || true
    fi
    if [[ -n "$router6" ]] && ip netns list | awk '{print $1}' | grep -Fxq "$router6"; then
      echo "DNSSEC IPv6 router link and routes:" >&2
      ip -n "$router6" addr show dev "$router_link6" >&2 || true
      ip -n "$router6" route >&2 || true
    fi
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

cat >"$tmp/network.toml" <<EOF
[network]
name = "$network"
cidr = "10.253.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "workloads"
cidr = "10.253.1.0/24"

[dns]
enabled = true
domain = "test.vnet.internal"

[[dns.forwarding]]
zone = "example.com"
upstreams = ["198.18.1.1:53"]
validate_dnssec = true
EOF

"$bin" --db "$db" apply "$tmp/network.toml" >/dev/null
"$bin" --db "$db" endpoint create "$network" workloads client >/dev/null
router="$(python3 -c 'import hashlib,sys; n=sys.argv[1].encode(); print("vnet-r-" + hashlib.sha256(len(n).to_bytes(8,"big") + n).digest()[:8].hex())' "$network")"

cat >"$tmp/network6.toml" <<EOF
[network]
name = "$network6"
cidr = "fd00:253::/32"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "workloads"
cidr = "fd00:253:1::/64"

[dns]
enabled = true
domain = "test.vnet.internal"

[[dns.forwarding]]
zone = "example.com"
upstreams = ["198.18.2.1:53"]
validate_dnssec = true
EOF
"$bin" --db "$db" apply "$tmp/network6.toml" >/dev/null
"$bin" --db "$db" endpoint create "$network6" workloads client >/dev/null
router6="$(python3 -c 'import hashlib,sys; n=sys.argv[1].encode(); print("vnet-r-" + hashlib.sha256(len(n).to_bytes(8,"big") + n).digest()[:8].hex())' "$network6")"

# Give the router namespace one private veth path to a DNS relay in the host
# namespace. The relay forwards only DNS packets to the chosen public resolver.
ip link add "$host_link" type veth peer name "$router_link"
ip link set "$router_link" netns "$router"
ip addr add 198.18.1.1/30 dev "$host_link"
ip link set "$host_link" up
ip -n "$router" addr add 198.18.1.2/30 dev "$router_link"
ip -n "$router" link set "$router_link" up
ip link add "$host_link6" type veth peer name "$router_link6"
ip link set "$router_link6" netns "$router6"
ip addr add 198.18.2.1/30 dev "$host_link6"
ip link set "$host_link6" up
ip -n "$router6" addr add 198.18.2.2/30 dev "$router_link6"
ip -n "$router6" link set "$router_link6" up

cat >"$tmp/dns-relay.py" <<'PY'
import socket, struct, sys, threading

bind_ip, upstream_ip, log_path = sys.argv[1:]
log = open(log_path, "a", buffering=1)

def observe(query):
    offset = 12
    while query[offset]:
        offset += 1 + query[offset]
    offset += 1
    qtype = struct.unpack_from("!H", query, offset)[0]
    log.write(str(qtype) + "\n")

def udp_loop():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((bind_ip, 53))
    while True:
        query, peer = server.recvfrom(4096)
        try:
            observe(query)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                upstream.settimeout(3)
                upstream.sendto(query, (upstream_ip, 53))
                answer, _ = upstream.recvfrom(4096)
            server.sendto(answer, peer)
        except OSError:
            continue

def read_exact(stream, size):
    data = b""
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise EOFError("short DNS TCP frame")
        data += part
    return data

def tcp_client(conn):
    with conn:
        conn.settimeout(5)
        size = struct.unpack("!H", read_exact(conn, 2))[0]
        query = read_exact(conn, size)
        observe(query)
        with socket.create_connection((upstream_ip, 53), timeout=4) as upstream:
            upstream.sendall(struct.pack("!H", len(query)) + query)
            answer_size = struct.unpack("!H", read_exact(upstream, 2))[0]
            answer = read_exact(upstream, answer_size)
        conn.sendall(struct.pack("!H", len(answer)) + answer)

def tcp_loop():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((bind_ip, 53))
    server.listen()
    while True:
        conn, _ = server.accept()
        threading.Thread(target=tcp_client, args=(conn,), daemon=True).start()

threading.Thread(target=udp_loop, daemon=True).start()
tcp_loop()
PY
python3 "$tmp/dns-relay.py" 198.18.1.1 "$resolver" "$tmp/upstream.log" >/dev/null 2>&1 &
proxy_pids+=("$!")
python3 "$tmp/dns-relay.py" 198.18.2.1 "$resolver" "$tmp/upstream.log" >/dev/null 2>&1 &
proxy_pids+=("$!")
sleep 0.2

cat >"$tmp/probe.py" <<'PY'
import socket, struct, sys

family = socket.AF_INET6 if sys.argv[1] == "ipv6" else socket.AF_INET

def query(name, transport, checking_disabled=False):
    ident = 0x5a17
    qname = b"".join(bytes((len(label),)) + label for label in name.rstrip(".").encode().split(b".")) + bytes((0,))
    flags = 0x0100 | (0x0010 if checking_disabled else 0)
    packet = struct.pack("!HHHHHH", ident, flags, 1, 0, 0, 1) + qname + struct.pack("!HH", 1, 1)
    packet += bytes((0,)) + struct.pack("!HHIH", 41, 1232, 0x8000, 0)
    resolver = next(line.split()[1] for line in open("/etc/resolv.conf") if line.startswith("nameserver "))
    if transport == "udp":
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(6)
            address = (resolver, 53, 0, 0) if family == socket.AF_INET6 else (resolver, 53)
            sock.sendto(packet, address)
            return sock.recv(4096)
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(6)
        address = (resolver, 53, 0, 0) if family == socket.AF_INET6 else (resolver, 53)
        sock.connect(address)
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        stream = sock.makefile("rb")
        return stream.read(struct.unpack("!H", stream.read(2))[0])

for transport in ("udp", "tcp"):
    response = query("example.com.", transport)
    ident, flags, questions, answers = struct.unpack_from("!4H", response)
    assert ident == 0x5a17 and flags & 15 == 0 and questions == 1 and answers > 0, (transport, response)
    assert flags & 0x0020, f"{transport} response did not carry locally validated AD"

unchecked = query("example.com.", "udp", checking_disabled=True)
_, flags, questions, answers = struct.unpack_from("!4H", unchecked)
assert flags & 15 == 0 and questions == 1 and answers > 0, unchecked
assert flags & 0x0010, "CD was not preserved"
assert not flags & 0x0020, "CD response incorrectly claimed AD"
print("DNSSEC_PUBLIC_ROUTER_ACCEPTANCE_PASSED_" + sys.argv[1].upper())
PY

"$bin" --db "$db" run --network "$network" --subnet workloads --name probe -- python3 "$tmp/probe.py" ipv4
"$bin" --db "$db" run --network "$network6" --subnet workloads --name probe6 -- python3 "$tmp/probe.py" ipv6
if ! grep -qx 48 "$tmp/upstream.log"; then
  echo "DNSSEC chain lookup did not request DNSKEY from the configured resolver" >&2
  exit 1
fi
