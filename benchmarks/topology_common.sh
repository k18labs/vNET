# Shared setup for the isolated overlay and gateway benchmarks.

bench_fail() {
  printf '%s\n' "$*" >&2
  exit 2
}

bench_require() {
  [[ "$(uname -s)" == Linux && "$EUID" == 0 ]] ||
    bench_fail "run as root on Linux (the benchmark creates network namespaces)"
  local tool
  for tool in ip ss iperf3 ping python3 sysctl "$@"; do
    command -v "$tool" >/dev/null || bench_fail "required tool not found: $tool"
  done
}

bench_options() {
  warmup="${VNET_BENCH_WARMUP_SECONDS:-5}"
  probes="${VNET_BENCH_RTT_PROBES:-100}"
  iterations="${VNET_BENCH_ITERATIONS:-3}"
}

bench_validate() {
  python3 -B -m benchmarks.topology_result "$1" "$2" "$mtu" "$packet_bytes" \
    "$flows" "$duration" "$warmup" "$probes" "$iterations"
}

bench_cleanup() {
  local status="$1" ns pid pids
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -n "$measure_pid" ]]; then
    kill "$measure_pid" 2>/dev/null || true
    wait "$measure_pid" 2>/dev/null || true
  fi
  for ns in "${owned_namespaces[@]}"; do
    pids="$(ip netns pids "$ns")" || status=1
    for pid in $pids; do
      kill -KILL "$pid" 2>/dev/null || true
    done
    if ! ip netns del "$ns"; then
      printf 'could not remove benchmark namespace %s\n' "$ns" >&2
      (( status != 0 )) || status=1
    fi
  done
  if [[ -n "$tmp" ]] && ! rm -rf -- "$tmp"; then
    (( status != 0 )) || status=1
  fi
  trap - INT TERM HUP
  return "$status"
}

bench_signal() {
  if (( creating_resource )); then
    pending_signal="$1"
  else
    exit "$1"
  fi
}

bench_resource_ready() {
  creating_resource=0
  if (( pending_signal )); then
    exit "$pending_signal"
  fi
}

# The parent defers the signal while this command runs. The creator must survive
# the same process-group signal long enough to return its creation status.
bench_create() (
  trap '' INT TERM HUP
  exec "$@"
)

bench_scope() {
  owned_namespaces=()
  measure_pid=""
  tmp=""
  pending_signal=0
  creating_resource=1
  trap 'bench_cleanup "$?" || exit "$?"' EXIT
  trap 'bench_signal 130' INT
  trap 'bench_signal 143' TERM
  trap 'bench_signal 129' HUP
  local suffix="$BASHPID-$RANDOM-$RANDOM"
  local candidate="${TMPDIR:-/tmp}/vnetbench.$suffix"
  tag="vnb-$suffix"
  if bench_create mkdir -m 700 -- "$candidate"; then
    tmp="$candidate"
  else
    bench_resource_ready
    bench_fail "cannot create the benchmark temporary directory"
  fi
  bench_resource_ready
}

bench_namespace() {
  local ns="$1"
  creating_resource=1
  if bench_create ip netns add "$ns"; then
    owned_namespaces+=("$ns")
  else
    bench_resource_ready
    bench_fail "cannot create network namespace $ns (requires namespace mounts and network administration privileges)"
  fi
  bench_resource_ready
  ip -n "$ns" link set lo up
}

bench_veth() {
  local left_ns="$1" left_dev="$2" right_ns="$3" right_dev="$4" link_mtu="$5"
  ip link add name "$left_dev" netns "$left_ns" type veth peer name "$right_dev" netns "$right_ns" ||
    bench_fail "cannot create a veth pair in the benchmark namespaces (kernel veth support is required)"
  ip -n "$left_ns" link set "$left_dev" mtu "$link_mtu" up
  ip -n "$right_ns" link set "$right_dev" mtu "$link_mtu" up
}

bench_forwarding() {
  local ns="$1" family="$2" setting=net.ipv4.ip_forward
  [[ "$family" != ipv6 ]] || setting=net.ipv6.conf.all.forwarding
  ip netns exec "$ns" sysctl -qw "$setting=1" ||
    bench_fail "cannot enable $family forwarding in benchmark namespace $ns"
}

bench_measure() {
  local scenario="$1" family="$2" status=0
  shift 2
  creating_resource=1
  python3 -B -m benchmarks.topology_result "$scenario" "$family" "$mtu" "$packet_bytes" \
    "$flows" "$duration" "$warmup" "$probes" "$iterations" --measure "$@" &
  measure_pid=$!
  bench_resource_ready
  wait "$measure_pid" || status=$?
  measure_pid=""
  return "$status"
}
