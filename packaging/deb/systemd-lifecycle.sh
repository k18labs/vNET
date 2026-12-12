#!/usr/bin/env bash
set -euo pipefail

# Exercise a real systemd manager with a substitute sleep target and agent.
[[ $(id -u) == 0 ]] || { echo "systemd guard test requires root" >&2; exit 2; }
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
stage="$(mktemp -d /run/vnet-guard-test.XXXXXX)"
prefix="vnet-guard-test-${stage##*.}"
agent="$prefix-agent.service"
guard="$prefix.service"
sleep_target="$prefix-sleep.target"
sleeper="$prefix-sleeper.service"
units=/run/systemd/system
for unit in "$agent" "$guard" "$sleep_target" "$sleeper"; do
    test ! -e "$units/$unit"
done
cleanup() {
    systemctl stop "$sleeper" "$sleep_target" "$guard" "$agent" 2>/dev/null || true
    systemctl reset-failed "$guard" "$agent" 2>/dev/null || true
    systemctl disable --runtime "$guard" 2>/dev/null || true
    rm -f "$units/$agent" "$units/$guard" "$units/$sleep_target" "$units/$sleeper"
    rm -rf "$stage"
    systemctl daemon-reload
}
trap cleanup EXIT

# Keep all runtime markers and unit names isolated from installed vNET services.
printf '#!%s\n' "$(command -v sh)" >"$stage/guard"
sed -e '1d' \
    -e "s|state_dir=/run/vnet|state_dir=$stage/state|" \
    -e "s|agent=vnet-agent.service|agent=$agent|" \
    -e "s|/usr/sbin/vnet-agent --verify-suspend-fence|$stage/verify|" \
    "$repo_root/deploy/systemd/vnet-suspend-guard" >>"$stage/guard"
{
    printf '#!/usr/bin/env sh\n'
    printf ': >"%s/readback"\n' "$stage"
    printf 'if [ -e "%s/abort-prepare" ]; then touch "%s/verifying"; sleep 30; fi\n' "$stage" "$stage"
    printf 'test ! -e "%s/gate-open"\n' "$stage"
} >"$stage/verify"
cat >"$stage/agent" <<'AGENT'
#!/usr/bin/env sh
trap 'read -r code <"$1"; exit "$code"' TERM
touch "$2"
while :; do sleep 1 & wait "$!"; done
AGENT
chmod 0755 "$stage/guard" "$stage/verify" "$stage/agent"
sed -e "s|sleep.target|$sleep_target|g" \
    -e "s|vnet-agent.service|$agent|g" \
    -e "s|/usr/lib/vnet/vnet-suspend-guard|$stage/guard|g" \
    "$repo_root/deploy/systemd/vnet-suspend-guard.service" >"$units/$guard"
condition="$(grep '^ConditionPathExists=!' "$repo_root/deploy/systemd/vnet-agent.service")"
printf '[Unit]\n%s\n[Service]\nType=simple\nExecStart=%s/agent %s/exit-code %s/agent-ready\n' \
    "${condition/\/run\/vnet\//$stage/state/}" "$stage" "$stage" "$stage" >"$units/$agent"
printf '[Unit]\nStopWhenUnneeded=yes\n' >"$units/$sleep_target"
{
    printf '[Unit]\nRequires=%s\nAfter=%s\n' "$sleep_target" "$sleep_target"
    printf '[Service]\nType=oneshot\nExecStart=/usr/bin/env sh -ec '
    printf '"touch %s/asleep; while [ ! -e %s/wake ]; do sleep 0.1; done"\n' "$stage" "$stage"
} >"$units/$sleeper"
systemctl daemon-reload
systemctl enable --runtime "$guard"

wait_until() {
    for _ in $(seq 1 50); do
        if "$@"; then return 0; fi
        sleep 0.1
    done
    journalctl --no-pager -n 30 -u "$agent" -u "$guard" -u "$sleeper" >&2
    return 1
}
inactive() {
    [[ $(systemctl show -p ActiveState --value "$1") == inactive ]]
}
start_agent() {
    rm -f "$stage/agent-ready"
    systemctl start "$agent"
    wait_until test -f "$stage/agent-ready"
}
try_sleep() {
    rm -f "$stage/asleep"
    if systemctl start "$sleeper"; then
        echo "sleep target ran without a verified fence" >&2
        exit 1
    fi
    test ! -e "$stage/asleep"
}

printf '0\n' >"$stage/exit-code"
start_agent
systemctl start --no-block "$sleeper"
wait_until test -f "$stage/asleep"
systemctl start "$agent"
inactive "$agent"
rm -f "$stage/agent-ready"
touch "$stage/wake"
wait_until inactive "$guard"
systemctl is-active --quiet "$agent"
wait_until test -f "$stage/agent-ready"

# A legacy process may exit cleanly while a grant is still open.
touch "$stage/gate-open"
rm -f "$stage/readback"
try_sleep
inactive "$agent"
test -f "$stage/readback"
rm "$stage/gate-open"
systemctl reset-failed "$guard"
try_sleep

# A failed stop also survives a manager reset until a proven shutdown.
printf '1\n' >"$stage/exit-code"
start_agent
try_sleep
systemctl reset-failed "$guard" "$agent"
try_sleep

printf '0\n' >"$stage/exit-code"
start_agent
systemctl start "$sleeper"
test -e "$stage/asleep"
wait_until inactive "$guard"
systemctl is-active --quiet "$agent"
systemctl stop "$agent"
systemctl start "$sleeper"
wait_until inactive "$guard"
inactive "$agent"

# Killing the prepare process bypasses its shell trap. systemd must release
# the start block and preserve the latch for the interrupted verification.
touch "$stage/abort-prepare"
systemctl start --no-block "$sleeper"
wait_until test -f "$stage/verifying"
systemctl kill --signal=KILL --kill-whom=main "$guard"
wait_until test ! -e "$stage/state/suspend-agent-block-start"
wait_until systemctl is-failed --quiet "$guard"
rm "$stage/abort-prepare"
systemctl reset-failed "$guard"
try_sleep
start_agent
echo "systemd sleep guard lifecycle passed"
