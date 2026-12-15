#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this integration test as root (it creates Linux network namespaces and temporary users)" >&2
  exit 2
fi

cli_bin="${1:-target/debug/vnet}"
helper_bin="${2:-target/debug/vnet-helper}"
if [[ "$cli_bin" != /* ]]; then
  cli_bin="$PWD/$cli_bin"
fi
if [[ "$helper_bin" != /* ]]; then
  helper_bin="$PWD/$helper_bin"
fi
chmod 755 "$cli_bin"
for binary in "$cli_bin" "$helper_bin"; do
  [[ -x "$binary" ]] || { echo "binary is missing or not executable: $binary" >&2; exit 2; }
done

# PID 1 is reused by containerized test runners, so combine it with random
# entropy to keep dataplane ownership markers unique across container runs.
tag="$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')"
operator_group="vnetit${tag}g"
operator_user="vnetit${tag}u"
denied_user="vnetit${tag}x"
network="vnetit${tag}"
remote_network="vntrm${tag}"
tmp="$(mktemp -d /var/tmp/vnet-helper-integration.XXXXXX)"
db_dir="$tmp/state"
db="$db_dir/vnet.db"
identity_db="$db_dir/vnet.identity.db"
decision_audit_db="$db_dir/vnet.decisions.db"
overlay_key="$tmp/overlay.key"
overlay_config="$tmp/overlays.toml"
socket_dir="/run/vnet-helper-it-$tag"
socket="$socket_dir/helper.sock"
socket_dir_created=false
helper_pid=""
decision_audit_server_pid=""
sentinel_pid=""
recovery_ns=""
race_pid=""
race_release=""
group_created=false
operator_created=false
denied_created=false
marker_path=""
remote_marker_dir_created=false
vnet_dir_created=false
prelaunch_probe_pid=""
prelaunch_sysctl_release=""
router_cleanup_allowed=false
remote_router_cleanup_allowed=false
phase="initializing"
router_ns=""
remote_router=""

router_namespace() {
  python3 - "$1" <<'PY'
import hashlib, sys
name = sys.argv[1].encode()
digest = hashlib.sha256(len(name).to_bytes(8, "big") + name).digest()
print("vnet-r-%016x" % int.from_bytes(digest[:8], "big"))
PY
}

netns_reference_exists() {
  local reference="/run/netns/$1"
  [[ -e "$reference" || -L "$reference" ]]
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ "$status" != 0 ]]; then
    echo "helper integration failed during phase: $phase" >&2
    if [[ -f "$tmp/apply-output.txt" ]]; then
      echo "allowlisted apply output:" >&2
      cat "$tmp/apply-output.txt" >&2
    fi
    if [[ -f "$tmp/helper.log" ]]; then
      echo "helper log:" >&2
      cat "$tmp/helper.log" >&2
    fi
  fi
  if [[ -n "$marker_path" ]]; then rm -f -- "$marker_path"; fi
  if [[ -n "$sentinel_pid" ]]; then kill "$sentinel_pid" 2>/dev/null || true; wait "$sentinel_pid" 2>/dev/null || true; fi
  if [[ -n "$decision_audit_server_pid" ]]; then kill "$decision_audit_server_pid" 2>/dev/null || true; wait "$decision_audit_server_pid" 2>/dev/null || true; fi
  if [[ -n "$race_pid" ]]; then
    [[ -z "$race_release" ]] || touch "$race_release" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$race_pid" 2>/dev/null || break; sleep 0.1; done
    kill "$race_pid" 2>/dev/null || true
    wait "$race_pid" 2>/dev/null || true
  fi
  if [[ -n "$prelaunch_probe_pid" ]]; then
    [[ -z "$prelaunch_sysctl_release" ]] || touch "$prelaunch_sysctl_release" 2>/dev/null || true
    if [[ -n "$helper_pid" ]]; then
      kill -KILL -- "-$helper_pid" 2>/dev/null || true
      wait "$helper_pid" 2>/dev/null || true
      helper_pid=""
    fi
    kill "$prelaunch_probe_pid" 2>/dev/null || true
    wait "$prelaunch_probe_pid" 2>/dev/null || true
  fi
  if [[ -n "$recovery_ns" ]] && netns_reference_exists "$recovery_ns"; then ip netns del "$recovery_ns" || true; fi
  if [[ -n "$helper_pid" ]]; then
    runuser -u "$operator_user" -- env VNET_PUBLICATION_LOCK_GID="$operator_gid" VNET_HELPER_SOCKET="$socket" \
      "$cli_bin" --db "$db" network delete "$remote_network" >/dev/null 2>&1 || true
    runuser -u "$operator_user" -- env VNET_PUBLICATION_LOCK_GID="$operator_gid" VNET_HELPER_SOCKET="$socket" \
      "$cli_bin" --db "$db" network delete "$network" >/dev/null 2>&1 || true
    kill "$helper_pid" 2>/dev/null || true
    wait "$helper_pid" 2>/dev/null || true
  fi
  if [[ "$router_cleanup_allowed" == true ]] && netns_reference_exists "$router_ns"; then
    ip netns del "$router_ns" 2>/dev/null || true
  fi
  if [[ "$remote_router_cleanup_allowed" == true ]] && netns_reference_exists "$remote_router"; then
    ip netns del "$remote_router" 2>/dev/null || true
  fi
  if [[ "$denied_created" == true ]]; then userdel "$denied_user" >/dev/null 2>&1 || true; fi
  if [[ "$operator_created" == true ]]; then userdel "$operator_user" >/dev/null 2>&1 || true; fi
  if [[ "$group_created" == true ]]; then groupdel "$operator_group" >/dev/null 2>&1 || true; fi
  if [[ -f "$tmp/host-ipv4-forwarding" ]]; then
    local after_ipv4 after_ipv6
    after_ipv4="$(sysctl -n net.ipv4.ip_forward)"
    after_ipv6="$(sysctl -n net.ipv6.conf.all.forwarding)"
    if [[ "$after_ipv4" != "$(cat "$tmp/host-ipv4-forwarding")" || "$after_ipv6" != "$(cat "$tmp/host-ipv6-forwarding")" ]]; then
      echo "host forwarding sysctls changed during helper integration" >&2
      status=1
    fi
    if ! nft -j list ruleset >"$tmp/host-firewall-after.json" 2>/dev/null; then
      echo "could not read host nftables ruleset after helper integration" >&2
      status=1
    else
      python3 - "$tmp/host-firewall-before.json" "$tmp/host-firewall-after.json" \
        "$tmp/host-firewall-before-normalized.json" "$tmp/host-firewall-after-normalized.json" <<'PY'
import json, sys

def normalize(value):
    if isinstance(value, dict):
        return {key: normalize(item) for key, item in value.items() if key != "counter"}
    if isinstance(value, list):
        return [normalize(item) for item in value]
    return value

for source, destination in zip(sys.argv[1:3], sys.argv[3:5]):
    with open(source) as stream:
        normalized = normalize(json.load(stream))
    with open(destination, "w") as stream:
        json.dump(normalized, stream, sort_keys=True)
PY
      if ! cmp -s "$tmp/host-firewall-before-normalized.json" "$tmp/host-firewall-after-normalized.json"; then
        echo "host nftables ruleset changed during helper integration (packet counters ignored)" >&2
        diff -u "$tmp/host-firewall-before-normalized.json" "$tmp/host-firewall-after-normalized.json" >&2 || true
        status=1
      fi
    fi
  fi
  if [[ "$socket_dir_created" == true ]]; then rm -rf -- "$socket_dir"; fi
  if [[ "${VNET_KEEP_INTEGRATION_TMP:-0}" == 1 ]]; then
    echo "preserved helper integration diagnostics at $tmp" >&2
  else
    rm -rf -- "$tmp"
  fi
  if [[ "$remote_marker_dir_created" == true ]]; then rmdir /var/lib/vnet/remote-routers 2>/dev/null || true; fi
  if [[ "$vnet_dir_created" == true ]]; then rmdir /var/lib/vnet 2>/dev/null || true; fi
  if [[ "$status" == 0 ]]; then
    echo "privileged helper integration passed (workload relay, exec locking, disconnect, recovery, reconciliation, unchanged host forwarding/firewall)"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

chmod 755 "$tmp"
install -o root -g root -m 755 "$cli_bin" "$tmp/vnet"
cli_bin="$tmp/vnet"
install -o root -g root -m 644 "$(dirname "${BASH_SOURCE[0]}")/helper_workload.py" "$tmp/helper_workload.py"
router_ns="$(router_namespace "$network")"
remote_router="$(router_namespace "$remote_network")"

sysctl -n net.ipv4.ip_forward >"$tmp/host-ipv4-forwarding"
sysctl -n net.ipv6.conf.all.forwarding >"$tmp/host-ipv6-forwarding"
nft -j list ruleset >"$tmp/host-firewall-before.json"

phase="create temporary operator accounts and provision database"
groupadd "$operator_group"
group_created=true
operator_gid="$(getent group "$operator_group" | cut -d: -f3)"
useradd --system --no-create-home --gid "$operator_gid" "$operator_user"
operator_created=true
useradd --system --no-create-home --gid "$operator_gid" "$denied_user"
denied_created=true

install -d -o root -g "$operator_gid" -m 2770 "$db_dir"
install -o "$operator_user" -g "$operator_gid" -m 600 /dev/null "$db"
install -o "$operator_user" -g "$operator_gid" -m 600 /dev/null "$identity_db"
install -o root -g root -m 600 /dev/null "$decision_audit_db"
printf '%s\n' 'AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=' >"$overlay_key"
chown root:root "$overlay_key"
chmod 600 "$overlay_key"
cat >"$overlay_config" <<EOF
[[overlays]]
network = "$network"
identity = "not-enrolled"
private_key_file = "$overlay_key"
addresses = ["10.249.0.1/32"]
listen_port = 51999
automatic_reconcile = false
EOF
chown root:root "$overlay_config"
chmod 644 "$overlay_config"
[[ ! -e "$socket_dir" && ! -L "$socket_dir" ]] || { echo "refusing to replace preexisting helper runtime directory: $socket_dir" >&2; exit 1; }
install -d -o root -g "$operator_gid" -m 750 "$socket_dir"
socket_dir_created=true
if [[ -L /var/lib/vnet ]]; then
  echo "refusing to use symlinked /var/lib/vnet" >&2
  exit 1
fi
if [[ ! -e /var/lib/vnet ]]; then
  install -d -o root -g root -m 755 /var/lib/vnet
  vnet_dir_created=true
elif [[ ! -d /var/lib/vnet || "$(stat -c %u /var/lib/vnet)" != 0 ]] || (( (8#$(stat -c %a /var/lib/vnet) & 0022) != 0 )); then
  echo "refusing to use untrusted /var/lib/vnet" >&2
  exit 1
fi
if [[ -L /var/lib/vnet/remote-routers ]]; then
  echo "refusing to use symlinked remote router ownership directory" >&2
  exit 1
fi
if [[ ! -e /var/lib/vnet/remote-routers ]]; then
  install -d -o root -g root -m 700 /var/lib/vnet/remote-routers
  remote_marker_dir_created=true
elif [[ ! -d /var/lib/vnet/remote-routers || "$(stat -c %u /var/lib/vnet/remote-routers)" != 0 || "$(stat -c %a /var/lib/vnet/remote-routers)" != 700 ]]; then
  echo "refusing to use untrusted remote router ownership directory" >&2
  exit 1
fi

operator_uid="$(id -u "$operator_user")"
phase="start privileged helper"
# The trampoline verifies the owner and mode of the running helper image.
install -o root -g root -m 755 "$helper_bin" "$tmp/vnet-helper"
helper_bin="$tmp/vnet-helper"
install -d -m 755 "$tmp/bin"
real_sysctl="$(command -v sysctl)"
install -o root -g root -m 755 "$real_sysctl" "$tmp/bin/sysctl"
start_helper() {
( umask 0002; export PATH="$tmp/bin:$PATH"; exec setsid "$helper_bin" --database "$db" --identity-database "$identity_db" --overlay-config "$overlay_config" --decision-audit-db "$decision_audit_db" --decision-audit-group 16 --socket "$socket" --socket-gid "$operator_gid" --allow-uid "$operator_uid" ) >>"$tmp/helper.log" 2>&1 &
helper_pid=$!
for _ in $(seq 1 100); do
  if [[ -S "$socket" && -e "$db.publication.lock" ]] && ss -xlH | grep -F -- "$socket" >/dev/null; then break; fi
  if ! kill -0 "$helper_pid" 2>/dev/null; then
    cat "$tmp/helper.log" >&2
    echo "vnet-helper exited before becoming ready" >&2
    exit 1
  fi
  sleep 0.1
done
ss -xlH | grep -F -- "$socket" >/dev/null || { cat "$tmp/helper.log" >&2; echo "vnet-helper did not become ready" >&2; exit 1; }
}
start_helper

cat >"$tmp/allowed.toml" <<EOF
[network]
name = "$network"
cidr = "10.249.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "workloads"
cidr = "10.249.1.0/24"

[[policies]]
name = "audit-allow"
source = "workloads"
destination = "workloads"
protocol = "tcp"
ports = [18080]
action = "allow"

[[policies]]
name = "audit-deny"
source = "workloads"
destination = "workloads"
protocol = "tcp"
ports = [18081]
action = "deny"
EOF
chmod 644 "$tmp/allowed.toml"
operator_uid="$(id -u "$operator_user")"
run_operator() {
  runuser -u "$operator_user" -- env \
    VNET_PUBLICATION_LOCK_GID="$operator_gid" \
    VNET_HELPER_SOCKET="$socket" \
    "$cli_bin" --db "$db" "$@"
}
delete_network_with_publication_lock_retry() {
  local network="$1" output status attempt
  for attempt in $(seq 1 300); do
    if output="$(run_operator network delete "$network" 2>&1)"; then
      [[ -z "$output" ]] || printf '%s\n' "$output"
      return 0
    else
      status=$?
    fi
    if [[ "$output" != *"failed to acquire controller publication lock (Resource temporarily unavailable)"* ]]; then
      printf '%s\n' "$output" >&2
      return "$status"
    fi
    sleep 0.1
  done
  printf '%s\n' "$output" >&2
  echo "network deletion kept colliding with the watcher publication lock after bounded retries" >&2
  return 1
}

phase="reopen helper-initialized identity database as the operator"
run_operator --identity-db "$identity_db" nodes list --network "$network" >/dev/null

if netns_reference_exists "$router_ns"; then
  echo "refusing to use preexisting router namespace: $router_ns" >&2
  exit 1
fi
router_cleanup_allowed=true

# A client in the helper socket group but outside the UID allowlist must be
# rejected by SO_PEERCRED authorization before the request can reach SQLite.
phase="reject UID outside the allowlist"
cat >"$tmp/deny-probe.py" <<'PY'
import json, socket, struct, sys
sock = socket.socket(socket.AF_UNIX)
sock.connect(sys.argv[1])
body = json.dumps({"version": 1, "request_id": "unauthorized-probe", "operation": {"kind": "ReconcileNetwork", "network": "missing"}}).encode()
sock.sendall(struct.pack("!I", len(body)) + body)
def receive(count):
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        if not chunk:
            raise SystemExit("helper closed before replying to unauthorized UID")
        result.extend(chunk)
    return bytes(result)
size = struct.unpack("!I", receive(4))[0]
reply = json.loads(receive(size))
if "unauthorized" not in json.dumps(reply).lower():
    raise SystemExit(f"unexpected unauthorized UID response: {reply!r}")
PY
chmod 644 "$tmp/deny-probe.py"
runuser -u "$denied_user" -- python3 "$tmp/deny-probe.py" "$socket"
runuser -u "$denied_user" -- python3 "$tmp/helper_workload.py" "$socket" "$db" "$network" "$cli_bin" unauthorized

# This authorized, unprivileged mutation proves that the helper UID allowlist,
# shared DB permissions, bootstrap lock, host-netns check and dataplane path work.
phase="apply network as allowlisted unprivileged operator"
if ! run_operator apply "$tmp/allowed.toml" >"$tmp/apply-output.txt" 2>&1; then
  cat "$tmp/apply-output.txt" >&2
  exit 1
fi
ip netns exec "$router_ns" nft list table inet vnet >/dev/null

# An otherwise authorized UID must still be rejected when its socket peer is
# in a non-host network namespace.
phase="reject allowlisted peer outside the host network namespace"
ip netns exec "$router_ns" runuser -u "$operator_user" -- env \
  VNET_PUBLICATION_LOCK_GID="$operator_gid" VNET_HELPER_SOCKET="$socket" \
  python3 "$tmp/helper_workload.py" "$socket" "$db" "$network" "$cli_bin" unauthorized

# Exercise the public CLI path (not only the helper protocol probe) as the
# allowlisted non-root operator. The CLI must preserve both output streams,
# workload environment/cwd, and a nonzero exit status while the helper owns
# endpoint creation, namespace entry, and teardown.
phase="run a local workload through the public CLI as the allowlisted operator"
install -d -o "$operator_user" -g "$operator_gid" -m 700 "$tmp/cli-run-cwd"
(
  cd "$tmp/cli-run-cwd"
  export VNET_RUN_MARKER=ok
  set +e
  run_operator run --network "$network" --subnet workloads --name cli-run \
    -- /bin/sh -c 'printf "stdout:%s:%s\\n" "$VNET_RUN_MARKER" "$PWD"; printf "stderr\\n" >&2; exit 23' \
    >"$tmp/cli-run.stdout" 2>"$tmp/cli-run.stderr"
  printf '%s\n' "$?" >"$tmp/cli-run.status"
)
cli_run_status="$(cat "$tmp/cli-run.status")"
if [[ "$cli_run_status" != 23 ]]; then
  echo "vnet run returned $cli_run_status instead of 23" >&2
  echo "CLI stdout:" >&2
  cat "$tmp/cli-run.stdout" >&2
  echo "CLI stderr:" >&2
  cat "$tmp/cli-run.stderr" >&2
  python3 - "$db" <<'PY' >&2 || true
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    try:
        print("stored authority:", db.execute("SELECT controller FROM authority_meta WHERE singleton=1").fetchone())
    except sqlite3.Error as error:
        print("authority diagnostic unavailable:", error)
PY
  exit 1
fi
grep -Fx "stdout:ok:$tmp/cli-run-cwd" "$tmp/cli-run.stdout" >/dev/null
grep -Fx "stderr" "$tmp/cli-run.stderr" >/dev/null
python3 - "$db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert not db.execute("SELECT 1 FROM endpoints WHERE name='cli-run'").fetchone()
    assert not db.execute("SELECT 1 FROM run_sessions").fetchone()
PY

# A running workload may outlive deletion of its endpoint. Once that removal
# is reconciled, a same-name endpoint can receive a new ID and namespace. The
# old run's eventual cleanup must not tear down the replacement.
phase="preserve a same-name endpoint replacement when an older run exits"
race_name="cli-race"
race_dir="$tmp/cli-race"
race_pid_file="$race_dir/workload.pid"
race_release="$race_dir/release"
install -d -o "$operator_user" -g "$operator_gid" -m 700 "$race_dir"
(
  cd "$race_dir"
  run_operator run --network "$network" --subnet workloads --name "$race_name" \
    -- /bin/sh -c 'printf "%s\n" "$$" >"$1"; while [ ! -e "$2" ]; do sleep 0.05; done' \
    sh "$race_pid_file" "$race_release" >"$tmp/cli-race.stdout" 2>"$tmp/cli-race.stderr"
) &
race_pid=$!
for _ in $(seq 1 150); do
  [[ ! -s "$race_pid_file" ]] || break
  if ! kill -0 "$race_pid" 2>/dev/null; then
    cat "$tmp/cli-race.stderr" >&2
    echo "vnet run exited before its workload reached the barrier" >&2
    exit 1
  fi
  sleep 0.05
done
[[ -s "$race_pid_file" ]] || { echo "vnet run workload did not reach the barrier" >&2; exit 1; }
race_old_id=""
for _ in $(seq 1 100); do
  if race_old_id="$(python3 - "$db" "$race_name" <<'PY'
import json, sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    rows = db.execute("SELECT endpoint FROM run_sessions").fetchall()
endpoints = [json.loads(row[0]) for row in rows]
matches = [endpoint for endpoint in endpoints if endpoint["name"] == sys.argv[2]]
if len(matches) == 1:
    print(matches[0]["id"])
else:
    raise SystemExit(1)
PY
)"; then
    break
  fi
  sleep 0.05
done
[[ -n "$race_old_id" ]] || { echo "run endpoint intent was not persisted" >&2; exit 1; }
run_operator endpoint delete "$network" "$race_name" >/dev/null
python3 - "$db" "$race_old_id" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert not db.execute("SELECT 1 FROM endpoints WHERE id=?", (sys.argv[2],)).fetchone()
    assert db.execute("SELECT 1 FROM run_sessions WHERE endpoint_id=?", (sys.argv[2],)).fetchone()
PY
run_operator endpoint create "$network" workloads "$race_name" >"$tmp/cli-race-replacement.json"
race_new_id="$(python3 - "$tmp/cli-race-replacement.json" <<'PY'
import json, sys
with open(sys.argv[1]) as source:
    print(json.load(source)["id"])
PY
)"
[[ "$race_new_id" != "$race_old_id" ]]
race_namespace="$(run_operator endpoint namespace "$network" "$race_name")"
netns_reference_exists "$race_namespace"
race_address="$(python3 - "$tmp/cli-race-replacement.json" <<'PY'
import json, sys
with open(sys.argv[1]) as source:
    print(json.load(source)["address"])
PY
)"
ip netns exec "$race_namespace" ip -o address show | grep -F -- "$race_address" >/dev/null
touch "$race_release"
wait "$race_pid"
race_pid=""
race_release=""
python3 - "$db" "$race_name" "$race_new_id" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    row = db.execute("SELECT id FROM endpoints WHERE name=?", (sys.argv[2],)).fetchone()
    assert row == (sys.argv[3],), row
    assert not db.execute("SELECT 1 FROM run_sessions").fetchone()
PY
netns_reference_exists "$race_namespace"
ip netns exec "$race_namespace" ip -o address show | grep -F -- "$race_address" >/dev/null
run_operator endpoint delete "$network" "$race_name" >/dev/null
python3 - "$db" "$race_name" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert not db.execute("SELECT 1 FROM endpoints WHERE name=?", (sys.argv[2],)).fetchone()
    assert not db.execute("SELECT 1 FROM run_sessions").fetchone()
PY

# Overlay reconciliation is routed through the helper using its root-owned
# profile, and fails closed when the configured local identity is not enrolled.
phase="supervise local workload streams and exact endpoint incarnations"
write_lock_identities() {
  python3 - "$db" "$network" "$tmp/lock-identities" <<'PY'
import hashlib, os, sys
database, network, output = sys.argv[1:]
digest = hashlib.sha256(len(network.encode()).to_bytes(8, "big") + network.encode()).hexdigest()
paths = [database + ".publication.lock", "/run/vnet-writers/vnet-r-" + digest[:16]]
with open(output, "w") as stream:
    for path in paths:
        stat = os.stat(path)
        stream.write(f"{os.major(stat.st_dev):02x}:{os.minor(stat.st_dev):02x}:{stat.st_ino}\n")
PY
  chmod 644 "$tmp/lock-identities"
}
run_probe() {
  if [[ "$1" == relay ]]; then
    write_lock_identities
  fi
  runuser -u "$operator_user" -- env VNET_PUBLICATION_LOCK_GID="$operator_gid" VNET_HELPER_SOCKET="$socket" \
    VNET_TEST_LOCK_IDENTITIES="$tmp/lock-identities" \
    python3 "$tmp/helper_workload.py" "$socket" "$db" "$network" "$cli_bin" "$@"
}
run_probe blocked-control
run_probe atomic-intent
run_probe relay
run_probe invalid-state
run_probe remote-authority

phase="recover after helper death during first reconcile, before trampoline creation"
# Gate the first namespace-local sysctl command with an explicit barrier. The
# run intent must be durable when the wrapper reports that reconcile reached it;
# this avoids treating an unrelated open_exec SIGIO as the barrier.
prelaunch_sysctl_started="$tmp/prelaunch-sysctl-started"
prelaunch_sysctl_release="$tmp/prelaunch-sysctl-release"
cat >"$tmp/bin/sysctl" <<EOF
#!/bin/sh
: >"$prelaunch_sysctl_started"
while [ ! -e "$prelaunch_sysctl_release" ]; do /bin/sleep 0.01; done
exec "$real_sysctl" "\$@"
EOF
chmod 755 "$tmp/bin/sysctl"
run_probe prelaunch-crash &
prelaunch_probe_pid=$!
python3 - "$prelaunch_sysctl_started" "$helper_pid" "$db" <<'PY'
import os, pathlib, signal, sqlite3, sys, time
started, helper, database = sys.argv[1:]
helper = int(helper)
assert os.getpgid(helper) == helper
deadline = time.monotonic() + 20
while not pathlib.Path(started).exists() and time.monotonic() < deadline:
    time.sleep(0.01)
assert pathlib.Path(started).exists(), "reconcile did not reach the gated sysctl command"
deadline = time.monotonic() + 20
rows = []
while time.monotonic() < deadline:
    with sqlite3.connect(database, timeout=0.1) as db:
        rows = db.execute("SELECT r.child_pid,r.child_start_time,r.boot_id,e.name "
                          "FROM run_sessions r JOIN endpoints e ON e.id=r.endpoint_id").fetchall()
    if rows == [(None, None, None, "supervised-worker")]:
        break
    time.sleep(0.01)
assert rows == [(None, None, None, "supervised-worker")], rows
os.killpg(helper, signal.SIGKILL)
PY
wait "$prelaunch_probe_pid"
prelaunch_probe_pid=""
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
install -o root -g root -m 755 "$real_sysctl" "$tmp/bin/sysctl"
start_helper
python3 - "$db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    for table in ("run_sessions", "removed_endpoints", "endpoints"):
        assert not db.execute("SELECT 1 FROM " + table).fetchone(), table
PY

phase="preserve workload status and retry failed endpoint acknowledgment on restart"
run_probe cleanup-failure
kill "$helper_pid"
wait "$helper_pid" || true
start_helper
python3 - "$db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    for table in ("run_sessions", "removed_endpoints", "endpoints"):
        assert not db.execute("SELECT 1 FROM " + table).fetchone(), table
PY

phase="recover the saved incarnation after parent death and tombstone acknowledgment"
run_probe crash >"$tmp/crash-pid" &
probe_pid=$!
for _ in $(seq 1 150); do [[ ! -s "$tmp/crash-pid" ]] || break; sleep 0.1; done
[[ -s "$tmp/crash-pid" ]]
child_pid=$(cat "$tmp/crash-pid")
recovery_ns=$(run_operator endpoint namespace "$network" supervised-worker)
run_operator endpoint delete "$network" supervised-worker >/dev/null
[[ ! -e "/run/netns/$recovery_ns" ]]
kill -KILL "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
wait "$probe_pid"
python3 - "$child_pid" <<'PY'
import pathlib, sys, time
for _ in range(100):
    try:
        state = pathlib.Path(f"/proc/{int(sys.argv[1])}/stat").read_bytes().rsplit(b")", 1)[1].split()[0]
    except FileNotFoundError:
        break
    if state in (b"Z", b"X"):
        break
    time.sleep(.02)
else:
    sys.exit("parent-death signal did not terminate the workload")
PY
# Model leftover kernel state after its normal tombstone was acknowledged.
ip netns add "$recovery_ns"
setsid python3 -c 'import ctypes,threading,time; threading.Thread(target=time.sleep,args=(120,)).start(); ctypes.CDLL(None).pthread_exit(None)' &
sentinel_pid=$!
python3 - "$db" "$sentinel_pid" <<'PY'
import pathlib, sqlite3, sys, time
pid = int(sys.argv[2])
proc = pathlib.Path(f"/proc/{pid}")
for _ in range(200):
    stat = (proc/"stat").read_bytes().rsplit(b")", 1)[1].split()
    if stat[0] == b"Z" and len(list((proc/"task").iterdir())) > 1:
        break
    time.sleep(.01)
else:
    sys.exit("fixture leader did not exit with a live thread")
start = int(stat[19])
with sqlite3.connect(sys.argv[1]) as db:
    assert not db.execute("SELECT 1 FROM removed_endpoints").fetchone()
    assert db.execute("UPDATE run_sessions SET child_pid=?, child_start_time=?", (pid, start.to_bytes(8, "big"))).rowcount == 1
PY
if timeout 10 "$helper_bin" --database "$db" --socket "$socket" --socket-gid "$operator_gid" --allow-uid "$operator_uid" >"$tmp/recovery-denial" 2>&1; then
  echo "accepted a still-live recorded child" >&2; exit 1
fi
grep -q 'is still alive' "$tmp/recovery-denial"
kill -0 "$sentinel_pid"
[[ -e "/run/netns/$recovery_ns" ]]
python3 - "$db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute("UPDATE run_sessions SET child_start_time=zeroblob(8)").rowcount == 1
PY
start_helper
kill -0 "$sentinel_pid"
[[ ! -e "/run/netns/$recovery_ns" ]]
recovery_ns=""
kill "$sentinel_pid"
wait "$sentinel_pid" || true
sentinel_pid=""
python3 - "$db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert not db.execute("SELECT 1 FROM run_sessions").fetchone()
PY

phase="reject un-enrolled local overlay identity"
if run_operator overlay reconcile --network "$network" >"$tmp/overlay-output.txt" 2>&1; then
  echo "overlay reconciliation unexpectedly succeeded for an un-enrolled identity" >&2
  exit 1
fi
grep -q 'InvalidDesiredState' "$tmp/overlay-output.txt" || {
  cat "$tmp/overlay-output.txt" >&2
  echo "overlay reconciliation did not return the expected membership error" >&2
  exit 1
}

# The opt-in watcher starts with the helper and retries failed authorization
# independently of manual CLI requests. This profile intentionally has no
# enrolled identity, so the expected outcome is a durable, redacted failure.
phase="record automatic overlay watcher failure for an unenrolled identity"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
cat >"$overlay_config" <<EOF
[[overlays]]
network = "$network"
identity = "not-enrolled"
private_key_file = "$overlay_key"
addresses = ["10.249.0.1/32"]
listen_port = 51999
automatic_reconcile = true
EOF
chown root:root "$overlay_config"
chmod 644 "$overlay_config"
start_helper
python3 - "$db" "$network" <<'PY'
import sqlite3, sys, time
path, network = sys.argv[1:]
deadline = time.monotonic() + 12
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        row = db.execute(
            "SELECT source, operation, outcome, target FROM audit_events "
            "WHERE source='helper' AND operation='overlay.automatic_reconcile' "
            "AND outcome='failed' AND target=?",
            (network,),
        ).fetchone()
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='failed' AND target=?",
            (network,),
        ).fetchone()[0]
    if row and count >= 2:
        assert row[0] == 'helper' and row[1] == 'overlay.automatic_reconcile'
        break
    time.sleep(0.1)
else:
    raise SystemExit('automatic watcher did not durably record its failed reconciliation')
PY

# Restart with an enrolled local identity so the opt-in watcher's startup pass
# can install a real owned interface. Seed the identity tables to the same
# post-enrollment state produced by IdentityStore::enroll; stop the helper first
# so the fixture does not race its SQLite connection.
phase="prepare an authorized local overlay identity for automatic reconciliation"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
overlay_public_key="$(wg pubkey <"$overlay_key")"
overlay_peer_public_key="$(wg genkey | wg pubkey)"
python3 - "$identity_db" "$network" "$overlay_public_key" "$overlay_peer_public_key" <<'PY'
import sqlite3, sys
path, network, public_key, peer_public_key = sys.argv[1:]
identity = "watcher-node"
peer_identity = "watcher-peer"
with sqlite3.connect(path) as db:
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("INSERT INTO nodes(identity,active) VALUES(?,1)", (identity,))
    db.execute(
        "INSERT INTO memberships(network,identity,tunnel_key) VALUES(?,?,?)",
        (network, identity, public_key),
    )
    db.execute(
        "INSERT INTO key_bindings(tunnel_key,network,identity) VALUES(?,?,?)",
        (public_key, network, identity),
    )
    db.execute(
        "INSERT INTO node_prefixes(identity,network,prefix) VALUES(?,?,?)",
        (identity, network, "10.249.0.1/32"),
    )
    db.execute("INSERT INTO nodes(identity,active) VALUES(?,1)", (peer_identity,))
    db.execute(
        "INSERT INTO memberships(network,identity,tunnel_key) VALUES(?,?,?)",
        (network, peer_identity, peer_public_key),
    )
    db.execute(
        "INSERT INTO key_bindings(tunnel_key,network,identity) VALUES(?,?,?)",
        (peer_public_key, network, peer_identity),
    )
    db.execute(
        "INSERT INTO node_prefixes(identity,network,prefix) VALUES(?,?,?)",
        (peer_identity, network, "10.250.0.0/24"),
    )
PY
for suffix in -wal -shm; do
  sidecar="$identity_db$suffix"
  if [[ -e "$sidecar" ]]; then
    chown "$operator_user:$operator_group" "$sidecar"
    chmod 600 "$sidecar"
  fi
done
cat >"$overlay_config" <<EOF
[[overlays]]
network = "$network"
identity = "watcher-node"
private_key_file = "$overlay_key"
addresses = ["10.249.0.1/32"]
listen_port = 51999
automatic_reconcile = true
EOF
chown root:root "$overlay_config"
chmod 644 "$overlay_config"

phase="reconcile the authorized local overlay during helper startup"
start_helper
for _ in $(seq 1 100); do
  if ip netns exec "$router_ns" ip -o -4 address show dev vnet-wg0 2>/dev/null | grep -Fq '10.249.0.1/32'; then
    break
  fi
  sleep 0.1
done
ip netns exec "$router_ns" wg show vnet-wg0 >/dev/null
ip netns exec "$router_ns" ip -d -o link show dev vnet-wg0 | grep -F 'vnet-overlay:' >/dev/null || {
  echo "automatic watcher interface is missing its ownership alias" >&2
  exit 1
}
ip netns exec "$router_ns" ip -o -4 address show dev vnet-wg0 | grep -F '10.249.0.1/32' >/dev/null || {
  echo "automatic watcher did not install the authorized overlay address at startup" >&2
  exit 1
}
python3 - "$db" "$network" <<'PY'
import sqlite3, sys, time
path, network = sys.argv[1:]
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
            (network,),
        ).fetchone()[0]
    if count >= 1:
        break
    time.sleep(0.05)
else:
    raise SystemExit("automatic startup install was not durably audited")
PY

phase="restart helper with a converged overlay without auditing a no-op"
watcher_interface_before="$(ip netns exec "$router_ns" wg show vnet-wg0 public-key)"
kill -TERM "$helper_pid"
shutdown_deadline=$((SECONDS + 10))
while kill -0 "$helper_pid" 2>/dev/null && (( SECONDS < shutdown_deadline )); do
  sleep 0.05
done
if kill -0 "$helper_pid" 2>/dev/null; then
  echo "helper did not exit promptly after SIGTERM while the overlay watcher was enabled" >&2
  exit 1
fi
wait "$helper_pid"
helper_pid=""
watcher_interface_after="$(ip netns exec "$router_ns" wg show vnet-wg0 public-key)"
[[ "$watcher_interface_after" == "$watcher_interface_before" ]] || {
  echo "graceful helper shutdown changed or removed the owned WireGuard overlay" >&2
  exit 1
}
start_helper
# The startup worker starts before the helper socket becomes ready. Give its
# no-op inspection time to finish, then ensure it emitted no repair event.
sleep 2
python3 - "$db" "$network" <<'PY'
import sqlite3, sys
path, network = sys.argv[1:]
with sqlite3.connect(path) as db:
    count = db.execute(
        "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
        "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
        (network,),
    ).fetchone()[0]
assert count == 1, f"converged helper restart should not add a repair audit, found {count} rows"
PY

phase="repair owned local overlay link drift on a periodic watcher pass"
# Interrupt the real watcher after RTM_NEWLINK succeeds, before it can set
# the alias. Only the helper uses this root-owned utility wrapper.
real_ip=$(command -v ip)
cat >"$tmp/bin/ip" <<EOF
#!/usr/bin/env bash
set -eu
if [[ \$* == "link add dev vnet-wg0 index "* ]]; then
  "$real_ip" "\$@"
  kill -KILL "$helper_pid"
  exit 0
fi
exec "$real_ip" "\$@"
EOF
chmod 755 "$tmp/bin/ip"
ip netns exec "$router_ns" ip link del dev vnet-wg0
for _ in $(seq 1 160); do
  kill -0 "$helper_pid" 2>/dev/null || break
  sleep 0.25
done
wait_status=0
if ! kill -0 "$helper_pid" 2>/dev/null; then
  wait "$helper_pid" || wait_status=$?
else
  echo "watcher did not reach WireGuard creation" >&2
  exit 1
fi
[[ "$wait_status" == 137 ]]
helper_pid=""
rm "$tmp/bin/ip"
python3 - "/run/vnet-overlay-owners/ns-$router_ns.membership" <<'PY'
import json, subprocess, sys
with open(sys.argv[1]) as journal:
    intent = json.load(journal)
assert set(intent) == {"state", "interface", "owner", "target", "socket", "index", "group", "alias"}
assert intent["state"] == "creating"
row, = json.loads(subprocess.check_output(["ip", "-N", "-j", "-d", "link", "show", "dev", "vnet-wg0"]))
assert row["ifindex"] == intent["index"] and int(row["group"]) == intent["group"]
assert row["linkinfo"]["info_kind"] == "wireguard" and "ifalias" not in row
assert "UP" not in row["flags"]
PY
start_helper
for _ in $(seq 1 140); do
  if ip netns exec "$router_ns" ip -o -4 address show dev vnet-wg0 2>/dev/null | grep -Fq '10.249.0.1/32'; then
    break
  fi
  sleep 0.25
done
ip netns exec "$router_ns" ip -o -4 address show dev vnet-wg0 | grep -F '10.249.0.1/32' >/dev/null || {
  echo "automatic watcher did not recreate the deleted owned overlay link" >&2
  exit 1
}
ip netns exec "$router_ns" ip -d -o link show dev vnet-wg0 | grep -F 'vnet-overlay:' >/dev/null || {
  echo "automatic watcher recreated the overlay without its ownership alias" >&2
  exit 1
}
python3 - "$db" "$network" <<'PY'
import sqlite3, sys, time
path, network = sys.argv[1:]
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
            (network,),
        ).fetchone()[0]
    if count >= 2:
        break
    time.sleep(0.05)
else:
    raise SystemExit(f"expected startup and drift-repair audit rows, found {count}")
PY

phase="preserve an ambiguous overlay route until its conflicting row is removed"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
# Append a same-prefix route with the same device, protocol and metric but a
# different preferred source. The receipt selector omits preferred source, so
# the watcher must refuse to guess which matching route entry it owns.
ip netns exec "$router_ns" ip -4 route append 10.250.0.0/24 \
  dev vnet-wg0 proto 242 metric 4242 src 10.249.0.1
ambiguous_failures_before="$(python3 - "$db" "$network" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    print(db.execute(
        "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
        "AND operation='overlay.automatic_reconcile' AND outcome='failed' AND target=?",
        (sys.argv[2],),
    ).fetchone()[0])
PY
)"
start_helper
python3 - "$db" "$network" "$ambiguous_failures_before" <<'PY'
import sqlite3, sys, time
path, network, baseline = sys.argv[1:]
baseline = int(baseline)
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='failed' AND target=?",
            (network,),
        ).fetchone()[0]
    if count > baseline:
        break
    time.sleep(0.05)
else:
    raise SystemExit("watcher did not report the ambiguous overlay route")
PY
ip netns exec "$router_ns" ip -j -4 route show table all 10.250.0.0/24 | python3 -c '
import json, sys
routes = json.load(sys.stdin)
matches = [r for r in routes if r.get("dev") == "vnet-wg0" and str(r.get("protocol")) == "242" and int(r.get("metric", -1)) == 4242]
assert len(matches) >= 2, routes
'
ip netns exec "$router_ns" wg show vnet-wg0 public-key | grep -Fx "$overlay_public_key" >/dev/null
ip netns exec "$router_ns" ip -4 route del 10.250.0.0/24 \
  dev vnet-wg0 proto 242 metric 4242 src 10.249.0.1
for _ in $(seq 1 100); do
  route_count="$(ip netns exec "$router_ns" ip -j -4 route show table all 10.250.0.0/24 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
  if [[ "$route_count" == 1 ]]; then break; fi
  sleep 0.1
done
[[ "$route_count" == 1 ]] || {
  echo "removing the conflicting route did not leave one owned peer route" >&2
  exit 1
}

phase="rotate the active local overlay key and retire the stale owned link"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
rotated_overlay_key="$tmp/overlay-rotated.key"
printf '%s\n' 'BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=' >"$rotated_overlay_key"
chown root:root "$rotated_overlay_key"
chmod 600 "$rotated_overlay_key"
old_overlay_public_key="$(wg pubkey <"$overlay_key")"
rotated_overlay_public_key="$(wg pubkey <"$rotated_overlay_key")"
# Mirror rotate_membership_key's durable state transition: bind the new key,
# then switch the active membership while retaining the historical key binding.
python3 - "$identity_db" "$network" "$old_overlay_public_key" "$rotated_overlay_public_key" <<'PY'
import sqlite3, sys
path, network, old_key, new_key = sys.argv[1:]
identity = "watcher-node"
with sqlite3.connect(path) as db:
    db.execute("PRAGMA foreign_keys=ON")
    db.execute(
        "INSERT INTO key_bindings(tunnel_key,network,identity) VALUES(?,?,?)",
        (new_key, network, identity),
    )
    changed = db.execute(
        "UPDATE memberships SET tunnel_key=? WHERE network=? AND identity=? AND tunnel_key=?",
        (new_key, network, identity, old_key),
    ).rowcount
assert changed == 1, f"expected one old membership key binding, changed {changed}"
PY
for suffix in -wal -shm; do
  sidecar="$identity_db$suffix"
  if [[ -e "$sidecar" ]]; then
    chown "$operator_user:$operator_group" "$sidecar"
    chmod 600 "$sidecar"
  fi
done
start_helper
for _ in $(seq 1 100); do
  if ! ip netns exec "$router_ns" ip link show dev vnet-wg0 >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
if ip netns exec "$router_ns" ip link show dev vnet-wg0 >/dev/null 2>&1; then
  echo "automatic watcher did not retire the interface using the rotated-out key" >&2
  exit 1
fi
python3 - "$db" "$network" <<'PY'
import sqlite3, sys, time
path, network = sys.argv[1:]
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
            (network,),
        ).fetchone()[0]
    if count >= 3:
        break
    time.sleep(0.05)
else:
    raise SystemExit(f"expected audited old-key retirement, found {count} applied rows")
PY

phase="preserve a foreign same-name tunnel interface after key rotation"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
key_rotation_failures_before="$(python3 - "$db" "$network" <<'PY'
import sqlite3, sys
path, network = sys.argv[1:]
with sqlite3.connect(path) as db:
    print(db.execute(
        "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
        "AND operation='overlay.automatic_reconcile' AND outcome='failed' AND target=?",
        (network,),
    ).fetchone()[0])
PY
)"
ip netns exec "$router_ns" ip link add dev vnet-wg0 type dummy
ip netns exec "$router_ns" ip link set dev vnet-wg0 up
start_helper
python3 - "$db" "$network" "$key_rotation_failures_before" <<'PY'
import sqlite3, sys, time
path, network, baseline = sys.argv[1:]
baseline = int(baseline)
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='failed' AND target=?",
            (network,),
        ).fetchone()[0]
    if count > baseline:
        break
    time.sleep(0.05)
else:
    raise SystemExit("watcher did not report the foreign same-name link")
PY
ip netns exec "$router_ns" ip -j -d link show dev vnet-wg0 | python3 -c '
import json, sys
links = json.load(sys.stdin)
assert len(links) == 1 and links[0].get("linkinfo", {}).get("info_kind") == "dummy", links
'

kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
ip netns exec "$router_ns" ip link del dev vnet-wg0

phase="restart with the rotated local overlay private key"
cat >"$overlay_config" <<EOF
[[overlays]]
network = "$network"
identity = "watcher-node"
private_key_file = "$rotated_overlay_key"
addresses = ["10.249.0.1/32"]
listen_port = 51999
automatic_reconcile = true
EOF
chown root:root "$overlay_config"
chmod 644 "$overlay_config"
start_helper
for _ in $(seq 1 100); do
  if ip netns exec "$router_ns" wg show vnet-wg0 public-key 2>/dev/null | grep -Fxq "$rotated_overlay_public_key"; then
    break
  fi
  sleep 0.1
done
ip netns exec "$router_ns" wg show vnet-wg0 public-key | grep -Fx "$rotated_overlay_public_key" >/dev/null || {
  echo "automatic watcher did not install the rotated local overlay key" >&2
  exit 1
}
python3 - "$db" "$network" <<'PY'
import sqlite3, sys, time
path, network = sys.argv[1:]
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
            (network,),
        ).fetchone()[0]
    if count >= 4:
        break
    time.sleep(0.05)
else:
    raise SystemExit(f"expected rotated-key installation audit, found {count} applied rows")
PY

phase="remove local overlay membership and retire its owned interface and routes"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
# Recreate an ambiguous duplicate owned-route selector before revocation. The
# watcher must retire only the receipt-owned interface; the kernel removes
# both route rows attached to that verified link.
ip netns exec "$router_ns" ip -4 route append 10.250.0.0/24 \
  dev vnet-wg0 proto 242 metric 4242 src 10.249.0.1
membership_applied_before="$(python3 - "$db" "$network" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    print(db.execute(
        "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
        "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
        (sys.argv[2],),
    ).fetchone()[0])
PY
)"
python3 - "$identity_db" "$network" <<'PY'
import sqlite3, sys
path, network = sys.argv[1:]
with sqlite3.connect(path) as db:
    db.execute("PRAGMA foreign_keys=ON")
    changed = db.execute(
        "DELETE FROM memberships WHERE network=? AND identity='watcher-node'",
        (network,),
    ).rowcount
assert changed == 1, f"expected one local membership removal, changed {changed}"
PY
start_helper
for _ in $(seq 1 100); do
  if ! ip netns exec "$router_ns" ip link show dev vnet-wg0 >/dev/null 2>&1; then break; fi
  sleep 0.1
done
if ip netns exec "$router_ns" ip link show dev vnet-wg0 >/dev/null 2>&1; then
  echo "automatic watcher did not retire the membership-revoked owned interface with ambiguous routes" >&2
  exit 1
fi
python3 - "$db" "$network" "$membership_applied_before" <<'PY'
import sqlite3, sys, time
path, network, baseline = sys.argv[1:]
baseline = int(baseline)
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
            (network,),
        ).fetchone()[0]
    if count > baseline:
        break
    time.sleep(0.05)
else:
    raise SystemExit(
        f"watcher did not audit ambiguous-route membership retirement; baseline={baseline}, count={count}"
    )
PY
python3 - "$router_ns" <<'PY'
import json, subprocess, sys
router = sys.argv[1]
raw = subprocess.check_output(
    ["ip", "netns", "exec", router, "ip", "-j", "-4", "route", "show", "table", "all", "10.250.0.0/24"],
    text=True,
)
routes = json.loads(raw)
if routes:
    raise SystemExit(f"membership removal left overlay route rows behind: {json.dumps(routes, sort_keys=True)}")
PY
python3 - "$db" "$network" <<'PY'
import sqlite3, sys, time
path, network = sys.argv[1:]
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
            (network,),
        ).fetchone()[0]
    if count >= 5:
        break
    time.sleep(0.05)
else:
    raise SystemExit(f"expected audited membership retirement, found {count} applied rows")
PY

phase="restore local overlay membership after the retirement check"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
python3 - "$identity_db" "$network" "$rotated_overlay_public_key" <<'PY'
import sqlite3, sys
path, network, public_key = sys.argv[1:]
with sqlite3.connect(path) as db:
    db.execute("UPDATE nodes SET active=1 WHERE identity='watcher-node'")
    db.execute(
        "INSERT INTO memberships(network,identity,tunnel_key) VALUES(?,?,?)",
        (network, "watcher-node", public_key),
    )
    db.execute(
        "INSERT INTO node_prefixes(identity,network,prefix) VALUES(?,?,?)",
        ("watcher-node", network, "10.249.0.1/32"),
    )
PY
for suffix in -wal -shm; do
  sidecar="$identity_db$suffix"
  if [[ -e "$sidecar" ]]; then
    chown "$operator_user:$operator_group" "$sidecar"
    chmod 600 "$sidecar"
  fi
done
start_helper
for _ in $(seq 1 100); do
  if ip netns exec "$router_ns" wg show vnet-wg0 public-key 2>/dev/null | grep -Fxq "$rotated_overlay_public_key"; then
    break
  fi
  sleep 0.1
done
ip netns exec "$router_ns" wg show vnet-wg0 public-key | grep -Fx "$rotated_overlay_public_key" >/dev/null || {
  echo "automatic watcher did not reinstall the authorized membership" >&2
  exit 1
}
python3 - "$db" "$network" <<'PY'
import sqlite3, sys, time
path, network = sys.argv[1:]
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
            (network,),
        ).fetchone()[0]
    if count >= 6:
        break
    time.sleep(0.05)
else:
    raise SystemExit(f"expected authorized membership installation audit, found {count} applied rows")
PY

phase="revoke the local overlay identity and retire its owned link"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
python3 - "$identity_db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    changed = db.execute(
        "UPDATE nodes SET active=0 WHERE identity='watcher-node'"
    ).rowcount
assert changed == 1, f"expected one active watcher identity, changed {changed}"
PY
for suffix in -wal -shm; do
  sidecar="$identity_db$suffix"
  if [[ -e "$sidecar" ]]; then
    chown "$operator_user:$operator_group" "$sidecar"
    chmod 600 "$sidecar"
  fi
done
start_helper
for _ in $(seq 1 100); do
  if ! ip netns exec "$router_ns" ip link show dev vnet-wg0 >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
if ip netns exec "$router_ns" ip link show dev vnet-wg0 >/dev/null 2>&1; then
  echo "automatic watcher did not retire the revoked identity's owned interface" >&2
  exit 1
fi
python3 - "$db" "$network" <<'PY'
import sqlite3, sys, time
path, network = sys.argv[1:]
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    with sqlite3.connect(path) as db:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
            "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
            (network,),
        ).fetchone()[0]
    if count >= 7:
        break
    time.sleep(0.05)
else:
    raise SystemExit(f"expected one audited identity revocation retirement, found {count} applied rows")
PY

phase="restart revoked overlay without duplicating its retirement audit"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
start_helper
sleep 2
if ip netns exec "$router_ns" ip link show dev vnet-wg0 >/dev/null 2>&1; then
  echo "revoked overlay interface reappeared after helper restart" >&2
  exit 1
fi
python3 - "$db" "$network" <<'PY'
import sqlite3, sys
path, network = sys.argv[1:]
with sqlite3.connect(path) as db:
    count = db.execute(
        "SELECT COUNT(*) FROM audit_events WHERE source='helper' "
        "AND operation='overlay.automatic_reconcile' AND outcome='applied' AND target=?",
        (network,),
    ).fetchone()[0]
assert count == 7, f"revoked no-op restart should not add an audit, found {count} rows"
PY

# Remove the router policy to simulate drift. A same-network apply must restore it.
phase="repair intentional router firewall drift"
ip netns exec "$router_ns" nft delete table inet vnet
run_operator apply "$tmp/allowed.toml" >/dev/null
ip netns exec "$router_ns" nft list table inet vnet >/dev/null

phase="create endpoint through helper as allowlisted unprivileged operator"
run_operator endpoint create "$network" workloads helper-endpoint >/dev/null
endpoint_namespace="$(run_operator endpoint namespace "$network" helper-endpoint)"
[[ -e "/run/netns/$endpoint_namespace" ]] || { echo "helper did not create endpoint namespace $endpoint_namespace" >&2; exit 1; }
run_operator endpoint list --network "$network" | python3 -c '
import json, sys
assert any(endpoint["name"] == "helper-endpoint" for endpoint in json.load(sys.stdin))
'

phase="capture helper-managed allow and deny decisions"
run_operator endpoint create "$network" workloads audit-client >/dev/null
run_operator endpoint create "$network" workloads audit-server >/dev/null
audit_client_ns="$(run_operator endpoint namespace "$network" audit-client)"
audit_server_ns="$(run_operator endpoint namespace "$network" audit-server)"
audit_client_ip="$(ip -j -n "$audit_client_ns" address show dev eth0 | python3 -c 'import json,sys; d=json.load(sys.stdin)[0]; print(next(a["local"] for a in d["addr_info"] if a["family"] == "inet" and not a["local"].startswith("169.254.")))')"
audit_server_ip="$(ip -j -n "$audit_server_ns" address show dev eth0 | python3 -c 'import json,sys; d=json.load(sys.stdin)[0]; print(next(a["local"] for a in d["addr_info"] if a["family"] == "inet" and not a["local"].startswith("169.254.")))')"
cat >"$tmp/audit-server.py" <<'PY'
import socket, time
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("0.0.0.0",18080))
s.listen()
s.settimeout(0.5)
end=time.monotonic()+20
while time.monotonic()<end:
    try:
        c,_=s.accept()
        c.close()
    except TimeoutError:
        pass
PY
ip netns exec "$audit_server_ns" python3 "$tmp/audit-server.py" >/dev/null 2>&1 &
decision_audit_server_pid=$!
sleep 0.3
ip netns exec "$audit_client_ns" python3 - "$audit_server_ip" <<'PY'
import socket, sys
s=socket.create_connection((sys.argv[1],18080),timeout=2)
s.close()
PY
if ip netns exec "$audit_client_ns" python3 - "$audit_server_ip" <<'PY'
import socket, sys
try:
    socket.create_connection((sys.argv[1],18081),timeout=1)
except OSError:
    raise SystemExit(0)
raise SystemExit("policy-denied connection unexpectedly succeeded")
PY
then
  :
else
  echo "unexpected client probe error for explicit deny" >&2
  exit 1
fi
for _ in $(seq 1 30); do
  if "$cli_bin" --db "$db" --decision-audit-db "$decision_audit_db" decision-audit events --limit 100 >"$tmp/helper-decisions.json" \
    && python3 - "$tmp/helper-decisions.json" "$db" "$network" "$audit_client_ip" "$audit_server_ip" <<'PY'
import json, sqlite3, sys
events=json.load(open(sys.argv[1]))["events"]
network=sys.argv[3]
with sqlite3.connect(sys.argv[2]) as db:
    revision=db.execute("SELECT revision FROM networks WHERE name=?",(network,)).fetchone()[0]
matched=[e for e in events if e["network_id"]==network and e["host_id"]=="local"]
allow=next((e for e in matched if e["verdict"].lower()=="allow" and e["reason"].lower()=="policy"),None)
deny=next((e for e in matched if e["verdict"].lower()=="deny" and e["reason"].lower()=="policy"),None)
if not allow or not deny:
    raise SystemExit(1)
for event in (allow,deny):
    assert event["applied_revision"]==revision, (event,revision)
    assert len(event["enforcement_fingerprint"])==64
    assert event["attribution"].lower()=="unknown" and event["endpoint_id"] is None
    encoded=json.dumps(event)
    assert sys.argv[4] not in encoded and sys.argv[5] not in encoded
PY
  then break; fi
  sleep 0.1
done
python3 - "$tmp/helper-decisions.json" "$db" "$network" "$audit_client_ip" "$audit_server_ip" <<'PY'
import json, sqlite3, sys
events=json.load(open(sys.argv[1]))["events"]
network=sys.argv[3]
with sqlite3.connect(sys.argv[2]) as db:
    revision=db.execute("SELECT revision FROM networks WHERE name=?",(network,)).fetchone()[0]
matched=[e for e in events if e["network_id"]==network and e["host_id"]=="local"]
assert any(e["verdict"].lower()=="allow" and e["reason"].lower()=="policy" and e["applied_revision"]==revision for e in matched), matched
assert any(e["verdict"].lower()=="deny" and e["reason"].lower()=="policy" and e["applied_revision"]==revision for e in matched), matched
assert all(e["attribution"].lower()=="unknown" and e["endpoint_id"] is None for e in matched)
assert all(len(e["enforcement_fingerprint"])==64 for e in matched)
encoded=json.dumps(matched)
assert sys.argv[4] not in encoded and sys.argv[5] not in encoded, "decision events retained endpoint addresses"
PY
kill "$decision_audit_server_pid" 2>/dev/null || true
wait "$decision_audit_server_pid" 2>/dev/null || true
decision_audit_server_pid=""
run_operator endpoint delete "$network" audit-client >/dev/null
run_operator endpoint delete "$network" audit-server >/dev/null

phase="remove helper decision capture on graceful shutdown"
kill -TERM "$helper_pid"
wait "$helper_pid"
helper_pid=""
ip netns exec "$router_ns" nft list chain inet vnet forward >"$tmp/shutdown-forward-rules.txt"
if grep -Eq 'log .*group 16' "$tmp/shutdown-forward-rules.txt"; then
  echo "graceful helper shutdown left decision capture rules installed" >&2
  exit 1
fi
grep -F 'tcp dport 18080' "$tmp/shutdown-forward-rules.txt" >/dev/null || {
  echo "graceful helper shutdown removed the explicit allow policy" >&2
  exit 1
}
grep -F 'tcp dport 18081' "$tmp/shutdown-forward-rules.txt" >/dev/null || {
  echo "graceful helper shutdown removed the explicit deny policy" >&2
  exit 1
}
start_helper
run_operator endpoint create "$network" workloads audit-shutdown-restart >/dev/null
for _ in $(seq 1 50); do
  ip netns exec "$router_ns" nft list table inet vnet >"$tmp/restarted-helper-rules.txt"
  if grep -Eq 'log .*group 16' "$tmp/restarted-helper-rules.txt"; then break; fi
  sleep 0.1
done
grep -Eq 'log .*group 16' "$tmp/restarted-helper-rules.txt" || {
  echo "helper restart did not restore opt-in decision capture" >&2
  cat "$tmp/restarted-helper-rules.txt" >&2
  cat "$tmp/helper.log" >&2
  exit 1
}
run_operator endpoint delete "$network" audit-shutdown-restart >/dev/null

phase="delete endpoint through helper as allowlisted unprivileged operator"
run_operator endpoint delete "$network" helper-endpoint >/dev/null
[[ ! -e "/run/netns/$endpoint_namespace" ]] || { echo "helper did not remove endpoint namespace $endpoint_namespace" >&2; exit 1; }
run_operator endpoint list --network "$network" | python3 -c '
import json, sys
assert all(endpoint["name"] != "helper-endpoint" for endpoint in json.load(sys.stdin))
'

# Simulate a durable remote ownership claim. Local helper reconciliation must
# reject it without making local dataplane changes; clear the marker before cleanup.
phase="reject remote-owned network"
if netns_reference_exists "$remote_router"; then
  echo "refusing to use preexisting remote router namespace: $remote_router" >&2
  exit 1
fi
remote_marker_candidate="/var/lib/vnet/remote-routers/${remote_router}.json"
[[ ! -e "$remote_marker_candidate" && ! -L "$remote_marker_candidate" ]] || { echo "unexpected remote ownership marker already exists: $remote_marker_candidate" >&2; exit 1; }
marker_path="$remote_marker_candidate"
remote_router_cleanup_allowed=true
printf '{"network":"%s","controller":"integration-controller","node":"integration-node"}\n' "$remote_network" >"$marker_path"
chown root:root "$marker_path"
chmod 600 "$marker_path"
sed "s/name = \"$network\"/name = \"$remote_network\"/; s/10\.249\./10.248./g" "$tmp/allowed.toml" >"$tmp/remote.toml"
chmod 644 "$tmp/remote.toml"
if run_operator apply "$tmp/remote.toml" >"$tmp/remote-output.txt" 2>&1; then
  echo "local helper unexpectedly reconciled a remotely owned network" >&2
  exit 1
fi
grep -qi 'RemoteOwned\|remote-owned' "$tmp/remote-output.txt" || {
  cat "$tmp/remote-output.txt" >&2
  echo "remote-owned reconciliation failed for an unexpected reason" >&2
  exit 1
}
( network="$remote_network"; run_probe remote-marker )
rm -f -- "$marker_path"
marker_path=""

phase="delete networks through helper"
run_operator network delete "$remote_network" >/dev/null
python3 - "$db" "$remote_network" <<'PY'
import sqlite3, sys

database, network = sys.argv[1:]
with sqlite3.connect(database) as store:
    operation = store.execute(
        "SELECT id,revision,status FROM operations WHERE network=? AND kind='network.delete' ORDER BY id DESC LIMIT 1",
        (network,),
    ).fetchone()
    assert operation is not None, f"missing deletion operation for {network}"
    operation_id, revision, status = operation
    assert status == "succeeded", f"deletion operation for {network} stayed {status}"
    targets = store.execute(
        "SELECT kind,status,observed_revision,applied_revision FROM operation_targets WHERE operation_id=?",
        (operation_id,),
    ).fetchall()
assert targets, f"deletion operation for {network} has no cleanup targets"
assert any(
    kind == "local" and target_status == "succeeded"
    and observed == revision and applied == revision
    for kind, target_status, observed, applied in targets
), f"local privileged cleanup did not complete at revision {revision}: {targets}"
PY
phase="restore authorized overlay before network deletion"
kill "$helper_pid"
wait "$helper_pid" 2>/dev/null || true
helper_pid=""
python3 - "$identity_db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    changed = db.execute(
        "UPDATE nodes SET active=1 WHERE identity='watcher-node'"
    ).rowcount
assert changed == 1, f"expected one identity reactivation, changed {changed}"
PY
for suffix in -wal -shm; do
  sidecar="$identity_db$suffix"
  if [[ -e "$sidecar" ]]; then
    chown "$operator_user:$operator_group" "$sidecar"
    chmod 600 "$sidecar"
  fi
done
start_helper
for _ in $(seq 1 100); do
  if ip netns exec "$router_ns" wg show vnet-wg0 public-key 2>/dev/null | grep -Fxq "$rotated_overlay_public_key"; then
    break
  fi
  sleep 0.1
done
ip netns exec "$router_ns" wg show vnet-wg0 public-key | grep -Fx "$rotated_overlay_public_key" >/dev/null || {
  echo "watcher did not reinstall the overlay after identity reactivation" >&2
  exit 1
}
phase="delete network while automatic overlay watcher remains active"
watcher_failures_before="$(grep -Fc "automatic overlay reconciliation failed" "$tmp/helper.log" || true)"
delete_network_with_publication_lock_retry "$network" >/dev/null
sleep 0.5
watcher_failures_after="$(grep -Fc "automatic overlay reconciliation failed" "$tmp/helper.log" || true)"
if (( watcher_failures_after > watcher_failures_before )); then
  echo "automatic watcher failed while the network was being deleted" >&2
  cat "$tmp/helper.log" >&2
  exit 1
fi
if netns_reference_exists "$router_ns"; then
  echo "network deletion left the router namespace and overlay interface behind" >&2
  exit 1
fi
kill "$helper_pid" 2>/dev/null || true
wait "$helper_pid" 2>/dev/null || true
helper_pid=""

# The EXIT trap performs final host-state assertions after cleanup as well.
