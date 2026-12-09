#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run as root (the benchmark creates Linux network namespaces)" >&2
  exit 2
fi

bin="${1:-target/release/vnet}"
iterations="${2:-20}"
if [[ ! -x "$bin" ]]; then
  echo "vnet executable not found: $bin" >&2
  exit 2
fi
if ! [[ "$iterations" =~ ^[0-9]+$ ]] || (( iterations < 3 || iterations > 200 )); then
  echo "iterations must be an integer from 3 to 200" >&2
  exit 2
fi

tmp="$(mktemp -d)"
db="$tmp/vnet.db"
network="vnetbench$$"
cleanup() {
  "$bin" --db "$db" network delete "$network" >/dev/null 2>&1 || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT

cat >"$tmp/network.toml" <<EOF
[network]
name = "$network"
cidr = "10.248.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "bench"
cidr = "10.248.1.0/24"
EOF

python3 - "$bin" "$db" "$network" "$tmp/network.toml" "$iterations" <<'PY'
import math
import subprocess
import sys
import time

binary, database, network, config, iterations = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
samples_ms = []
for index in range(iterations):
    subprocess.run([binary, "--db", database, "apply", config], check=True, stdout=subprocess.DEVNULL)
    command = [binary, "--db", database, "endpoint", "create", network, "bench", f"endpoint-{index}"]
    started = time.perf_counter_ns()
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
    samples_ms.append((time.perf_counter_ns() - started) / 1_000_000)
    subprocess.run([binary, "--db", database, "network", "delete", network], check=True, stdout=subprocess.DEVNULL)

ordered = sorted(samples_ms)
def percentile(value):
    return ordered[max(0, math.ceil(value * len(ordered)) - 1)]

print(f"successful endpoint creations: {len(samples_ms)}")
print(f"min:    {ordered[0]:.2f} ms")
print(f"median: {percentile(0.50):.2f} ms")
print(f"p95:    {percentile(0.95):.2f} ms")
print(f"max:    {ordered[-1]:.2f} ms")
PY
