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

cleanup() {
  "$bin" --db "$db" network delete "$red" >/dev/null 2>&1 || true
  "$bin" --db "$db" network delete "$blue" >/dev/null 2>&1 || true
  "$bin" --db "$db" network delete "$ipv6" >/dev/null 2>&1 || true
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

echo "private DNS integration passed (UDP/TCP, IPv4/IPv6 namespace resolvers, lifecycle, overlapping-network scope)"
