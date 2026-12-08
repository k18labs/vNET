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

cleanup() {
  "$bin" --db "$db" network delete "$red" >/dev/null 2>&1 || true
  "$bin" --db "$db" network delete "$blue" >/dev/null 2>&1 || true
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

"$bin" --db "$db" endpoint delete "$red" service >/dev/null
if "$bin" --db "$db" run --network "$red" --subnet workloads --name stale-check -- getent ahostsv4 service.test.vnet.internal >/dev/null 2>&1; then
  echo "deleted endpoint still resolved through private DNS" >&2
  exit 1
fi

echo "private DNS integration passed (namespace resolver, lifecycle, overlapping-network scope)"
