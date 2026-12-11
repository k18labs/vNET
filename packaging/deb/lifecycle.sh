#!/usr/bin/env bash
set -euo pipefail

package="${1:?usage: lifecycle.sh path/to/vnet_package.deb}"
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
package="$(realpath "$package")"
test -f "$package"

image=debian:bookworm-slim
if ! docker image inspect "$image" >/dev/null 2>&1; then
  for attempt in 1 2 3; do
    if docker pull "$image"; then
      break
    fi
    if (( attempt == 3 )); then
      echo "failed to pull $image after $attempt attempts" >&2
      exit 1
    fi
    sleep "$((attempt * 10))"
  done
fi

docker run --rm \
  -v "$package:/tmp/vnet.deb:ro" \
  "$image" \
  bash -euc '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install --no-install-recommends -y -qq adduser conntrack iproute2 nftables util-linux wireguard-tools

    mv /usr/bin/deb-systemd-helper /usr/bin/deb-systemd-helper.real
    cat >/usr/bin/deb-systemd-helper <<"STUB"
#!/bin/sh
printf "helper %s\\n" "$*" >>/tmp/vnet-service.log
exec /usr/bin/deb-systemd-helper.real "$@"
STUB
    cat >/usr/bin/deb-systemd-invoke <<"STUB"
#!/bin/sh
printf "invoke %s\\n" "$*" >>/tmp/vnet-service.log
if [ "$*" = "start vnet-agent.service" ] && [ -d /run/systemd/system ]; then
    # deb-systemd-invoke skips starts of disabled and inactive units.
    test -L /etc/systemd/system/multi-user.target.wants/vnet-agent.service || exit 0
    exec systemctl "$@"
fi
STUB
    chmod 0755 /usr/bin/deb-systemd-helper /usr/bin/deb-systemd-invoke
    dpkg --install /tmp/vnet.deb
    grep -q "^helper enable vnetd.service vnet-agent.service$" /tmp/vnet-service.log
    grep -q "^helper enable vnet-suspend-guard.service$" /tmp/vnet-service.log
    grep -q "^invoke start vnetd.service vnet-agent.service$" /tmp/vnet-service.log
    test "$(stat -c %a:%U:%G /usr/lib/vnet/vnet-suspend-guard)" = "755:root:root"
    guard_link=/etc/systemd/system/sleep.target.requires/vnet-suspend-guard.service
    test -L "$guard_link"

    test "$(getent group vnet-operators | cut -d: -f1)" = vnet-operators
    id vnet-operator >/dev/null
    operator_uid="$(id -u vnet-operator)"
    operator_gid="$(getent group vnet-operators | cut -d: -f3)"
    test "$(stat -c %a:%U:%G /var/lib/vnet)" = "2770:root:vnet-operators"
    test "$(stat -c %a:%U:%G /etc/vnet)" = "700:vnet-operator:vnet-operators"
    test "$(stat -c %a:%U:%G /var/lib/vnet-agent)" = "700:root:root"
    owners=/var/lib/vnet-agent/remote-routers
    test "$(stat -c %a:%U:%G "$owners")" = "700:root:root"
    if runuser -u vnet-operator -- test -w "$owners"; then exit 1; fi
    test "$(stat -c %a:%U:%G /etc/vnet/api.token)" = "600:vnet-operator:vnet-operators"
    test "$(wc -c </etc/vnet/api.token)" -eq 65
    grep -q "^VNET_OPERATOR_GID=${operator_gid}$" /etc/default/vnetd
    grep -q "^VNET_OPERATOR_UID=${operator_uid}$" /etc/default/vnet-helper

    printf "local token\n" >/etc/vnet/api.token
    chmod 0640 /etc/default/vnetd
    printf "# site managed\n" >>/etc/default/vnetd
    # Recreate the private owner directory used by manual pre-upgrade installs.
    chmod 0755 /var/lib/vnet
    legacy=/var/lib/vnet/remote-routers
    install -d -o root -g root -m 0700 "$legacy"
    owner_marker=vnet-r-0123456789abcdef.json
    canonical_marker=vnet-r-fedcba9876543210.json
    owner="{\"network\":\"test-network\",\"controller\":\"test-controller\",\"node\":\"test-node\"}"
    canonical_owner="{\"network\":\"another-network\",\"controller\":\"test-controller\",\"node\":\"test-node\"}"
    (umask 077; printf "%s\n" "$canonical_owner" >"$owners/$canonical_marker")
    printf "%s\n" "$owner" >/tmp/vnet-last-legacy-owner
    dpkg-deb --raw-extract /tmp/vnet.deb /tmp/vnet-upgrade
    old_version="$(dpkg-deb --field /tmp/vnet.deb Version)"
    sed -i "s/^Version: .*/Version: ${old_version}+1/" /tmp/vnet-upgrade/DEBIAN/control
    dpkg-deb --build --root-owner-group /tmp/vnet-upgrade /tmp/vnet-upgrade.deb >/dev/null

    # Drop the first start after migration. A later configure invocation
    # must remember the formerly active agent even after the legacy path moved.
    test ! -e /usr/bin/systemctl
    agent_link=/etc/systemd/system/multi-user.target.wants/vnet-agent.service
    test -L "$agent_link"
    rm "$agent_link"
    if [ -e /usr/sbin/policy-rc.d ]; then
        mv /usr/sbin/policy-rc.d /usr/sbin/policy-rc.d.original
    fi
    cat >/usr/sbin/policy-rc.d <<"STUB"
#!/bin/sh
if [ "$*" = "vnet-agent.service stop" ]; then
    printf "%s\n" "$*" >>/tmp/vnet-stop-policy.log
    if [ -e /tmp/vnet-policy-denies-stop ]; then exit 101; fi
fi
if [ "$*" = "vnet-agent.service start" ]; then
    printf "%s\n" "$*" >>/tmp/vnet-start-policy.log
    if [ -e /tmp/vnet-policy-denies-start ]; then exit 101; fi
    if [ -e /tmp/vnet-policy-explicitly-allows-start ]; then exit 104; fi
fi
exit 0
STUB
    chmod 0755 /usr/sbin/policy-rc.d
    mkdir -p /run/systemd/system
    cat >/usr/bin/systemctl <<"STUB"
#!/bin/sh
set -eu
state=/tmp/vnet-migrating-agent-state
case "$*" in
    "show --property=ActiveState --value vnet-agent.service") cat "$state" ;;
    "is-active --quiet vnet-agent.service") test "$(cat "$state")" = active ;;
    "stop vnet-agent.service")
        # Simulate a last claim made before the old process finishes stopping.
        test -f /var/lib/vnet-agent/restart-after-owner-migration
        install -o root -g root -m 0600 /tmp/vnet-last-legacy-owner \
            /var/lib/vnet/remote-routers/vnet-r-0123456789abcdef.json
        # A byte-identical copy of a canonical record can be deduplicated.
        install -o root -g root -m 0600 \
            /var/lib/vnet-agent/remote-routers/vnet-r-fedcba9876543210.json \
            /var/lib/vnet/remote-routers/vnet-r-fedcba9876543210.json
        printf "inactive\n" >"$state"
        ;;
    "start vnet-agent.service")
        printf "start\n" >>/tmp/vnet-migration-start-attempts
        test ! -e /tmp/vnet-migration-start-fails
        if [ ! -e /tmp/vnet-migration-start-skipped ]; then printf "active\n" >"$state"; fi
        ;;
    daemon-reload) ;;
    *) exit 2 ;;
esac
STUB
    chmod 0755 /usr/bin/systemctl
    printf "active\n" >/tmp/vnet-migrating-agent-state
    restart_pending=/var/lib/vnet-agent/restart-after-owner-migration
    touch /tmp/vnet-policy-denies-stop
    if dpkg --install --force-confold /tmp/vnet-upgrade.deb; then
        echo "package upgrade stopped the agent despite a policy denial" >&2
        exit 1
    fi
    grep -Fxq "vnet-agent.service stop" /tmp/vnet-stop-policy.log
    test "$(cat /tmp/vnet-migrating-agent-state)" = active
    test ! -e "$legacy/$owner_marker"
    test ! -e "$owners/$owner_marker"
    test ! -e "$restart_pending"
    rm /tmp/vnet-policy-denies-stop

    mv /usr/bin/find /usr/bin/find.real
    cat >/usr/bin/find <<"STUB"
#!/bin/sh
if [ "$1" = /var/lib/vnet/remote-routers ] && [ -e /tmp/vnet-fail-legacy-scan ]; then
    exit 1
fi
exec /usr/bin/find.real "$@"
STUB
    chmod 0755 /usr/bin/find
    touch /tmp/vnet-fail-legacy-scan
    if dpkg --configure vnet; then
        echo "package upgrade ignored a failed legacy ownership scan" >&2
        exit 1
    fi
    test "$(cat "$legacy/$owner_marker")" = "$owner"
    test ! -e "$owners/$owner_marker"
    test "$((0$(stat -c %a /var/lib/vnet) & 022))" -eq 0
    rm /tmp/vnet-fail-legacy-scan
    mv /usr/bin/find.real /usr/bin/find

    # Hold the same inode used by the real dataplane writers. Observe the
    # package request the native flock before checking it has not moved data.
    mkdir -m 0755 /run/vnet-writers
    writer_lock=/run/vnet-writers/${owner_marker%.json}
    (umask 077; printf "existing writer lock\n" >"$writer_lock")
    original_inode="$(stat -c %d:%i "$writer_lock")"
    exec 8<>"$writer_lock"
    flock -x 8
    mv /usr/bin/flock /usr/bin/flock.real
    cat >/usr/bin/flock <<"STUB"
#!/bin/sh
if [ "$*" = "-x 9" ]; then
    touch /tmp/vnet-writer-lock-requested
fi
exec /usr/bin/flock.real "$@"
STUB
    chmod 0755 /usr/bin/flock
    touch /tmp/vnet-migration-start-fails
    dpkg --configure vnet 8>&- >/tmp/vnet-migration.log 2>&1 &
    upgrade_pid=$!
    for _ in $(seq 1 50); do
        if [ -e /tmp/vnet-writer-lock-requested ] || ! kill -0 "$upgrade_pid" 2>/dev/null; then break; fi
        sleep 0.1
    done
    test -e /tmp/vnet-writer-lock-requested
    test -f "$legacy/$owner_marker"
    test ! -e "$owners/$owner_marker"
    flock -u 8
    exec 8>&-
    if wait "$upgrade_pid"; then
        echo "package configure succeeded before the migrated agent restarted" >&2
        exit 1
    fi
    cat /tmp/vnet-migration.log
    mv /usr/bin/flock.real /usr/bin/flock
    test "$(stat -c %d:%i "$writer_lock")" = "$original_inode"
    test "$(cat "$writer_lock")" = "existing writer lock"
    test "$(stat -c %a:%U:%h "/run/vnet-writers/${canonical_marker%.json}")" = "600:root:1"
    test ! -e "$legacy"
    test "$(cat "$owners/$owner_marker")" = "$owner"
    test "$(cat "$owners/$canonical_marker")" = "$canonical_owner"
    test "$(cat /tmp/vnet-migrating-agent-state)" = inactive
    test "$(stat -c %a:%U:%G "$restart_pending")" = "600:root:root"

    # A conflicting record must leave both ownership identities intact.
    chmod 0755 /var/lib/vnet
    install -d -o root -g root -m 0700 "$legacy"
    (umask 077; printf "%s\n" "$owner" >"$legacy/$canonical_marker")
    if dpkg --configure vnet; then
        echo "package configure replaced a conflicting owner" >&2
        exit 1
    fi
    test "$(cat "$legacy/$canonical_marker")" = "$owner"
    test "$(cat "$owners/$canonical_marker")" = "$canonical_owner"
    rm "$legacy/$canonical_marker"
    rmdir "$legacy"

    rm /tmp/vnet-migration-start-fails
    touch /tmp/vnet-policy-denies-start
    start_attempts="$(wc -l </tmp/vnet-migration-start-attempts)"
    rm -f /tmp/vnet-start-policy.log
    if dpkg --configure vnet; then
        echo "package configure started the agent despite a policy denial" >&2
        exit 1
    fi
    grep -Fxq "vnet-agent.service start" /tmp/vnet-start-policy.log
    test "$(wc -l </tmp/vnet-migration-start-attempts)" = "$start_attempts"
    test "$(cat /tmp/vnet-migrating-agent-state)" = inactive
    test -f "$restart_pending"
    rm /tmp/vnet-policy-denies-start

    touch /tmp/vnet-migration-start-skipped
    if dpkg --configure vnet; then
        echo "package configure succeeded after a skipped agent start" >&2
        exit 1
    fi
    test -f "$restart_pending"
    rm /tmp/vnet-migration-start-skipped
    touch /tmp/vnet-policy-explicitly-allows-start
    dpkg --configure vnet
    test "$(cat /tmp/vnet-migrating-agent-state)" = active
    test ! -e "$restart_pending"
    test ! -L "$agent_link"
    rm /usr/sbin/policy-rc.d
    if [ -e /usr/sbin/policy-rc.d.original ]; then
        mv /usr/sbin/policy-rc.d.original /usr/sbin/policy-rc.d
    fi
    rm /usr/bin/systemctl
    rmdir /run/systemd/system

    test "$(cat /etc/vnet/api.token)" = "local token"
    grep -q "^# site managed$" /etc/default/vnetd
    test "$(stat -c %a:%U:%G /etc/vnet/api.token)" = "600:vnet-operator:vnet-operators"
    grep -q "^helper update-state vnetd.service vnet-agent.service$" /tmp/vnet-service.log
    grep -q "^invoke try-restart vnetd.service vnet-agent.service$" /tmp/vnet-service.log
    test -L "$guard_link"
    test ! -e "$legacy"
    test "$(cat "$owners/$owner_marker")" = "$owner"
    test "$(stat -c %a:%U:%G "$owners/$owner_marker")" = "600:root:root"

    # Substitute the systemd bus at its CLI boundary in this systemd-free container.
    test ! -e /usr/bin/systemctl
    mv /usr/sbin/vnet-agent /usr/sbin/vnet-agent.real
    cat >/usr/sbin/vnet-agent <<"STUB"
#!/bin/sh
set -eu
test "$*" = --verify-suspend-fence
test -f /run/vnet/suspend-agent-block-start
test ! -e /tmp/vnet-gate-open
STUB
    chmod 0755 /usr/sbin/vnet-agent
    cat >/usr/bin/systemctl <<"STUB"
#!/bin/sh
set -eu
state=/tmp/vnet-agent-state
case "$*" in
    "show --property=ActiveState,Result,ExecMainCode,ExecMainStatus vnet-agent.service")
        cat "$state"
        ;;
    "stop vnet-agent.service")
        test -f /run/vnet/suspend-agent-active
        test ! -e /tmp/vnet-stop-fails
        cp /tmp/vnet-agent-stopped "$state"
        ;;
    "start vnet-agent.service")
        if [ -e /run/vnet/suspend-agent-block-start ]; then exit 0; fi
        test ! -e /tmp/vnet-start-fails
        if [ -e /tmp/vnet-start-skipped ]; then exit 0; fi
        printf "ActiveState=active\nResult=success\nExecMainCode=0\nExecMainStatus=0\n" >"$state"
        ;;
    *) exit 2 ;;
esac
STUB
    chmod 0755 /usr/bin/systemctl
    guard=/usr/lib/vnet/vnet-suspend-guard
    marker=/run/vnet/suspend-agent-active
    agent_state=/tmp/vnet-agent-state
    stopped=/tmp/vnet-agent-stopped
    printf "ActiveState=inactive\nResult=success\nExecMainCode=1\nExecMainStatus=0\n" >"$stopped"
    cp "$stopped" "$agent_state"
    "$guard" prepare
    "$guard" resume
    cmp "$agent_state" "$stopped"
    test ! -e "$marker"
    test "$(stat -c %a:%U:%G /run/vnet)" = "700:root:root"
    if runuser -u vnet-operator -- "$guard" resume; then exit 1; fi
    chmod 0777 /run/vnet
    if "$guard" prepare; then exit 1; fi
    chmod 0700 /run/vnet

    printf "ActiveState=active\nResult=success\nExecMainCode=0\nExecMainStatus=0\n" >/tmp/vnet-agent-active
    cp /tmp/vnet-agent-active "$agent_state"
    "$guard" prepare
    cmp "$agent_state" "$stopped"
    test "$(stat -c %a:%U:%G "$marker")" = "600:root:root"
    systemctl start vnet-agent.service
    cmp "$agent_state" "$stopped"
    touch /tmp/vnet-start-fails
    if "$guard" resume; then exit 1; fi
    test -f "$marker"
    rm /tmp/vnet-start-fails
    touch /tmp/vnet-start-skipped
    if "$guard" resume; then exit 1; fi
    test -f "$marker"
    rm /tmp/vnet-start-skipped
    "$guard" resume
    cmp "$agent_state" /tmp/vnet-agent-active
    test ! -e "$marker"

    touch /tmp/vnet-stop-fails
    if "$guard" prepare; then exit 1; fi
    test ! -e "$marker"
    rm /tmp/vnet-stop-fails

    printf "ActiveState=failed\nResult=exit-code\nExecMainCode=1\nExecMainStatus=1\n" >"$stopped"
    if "$guard" prepare; then exit 1; fi
    test ! -e "$marker"
    if "$guard" prepare; then exit 1; fi
    printf "ActiveState=inactive\nResult=success\nExecMainCode=0\nExecMainStatus=0\n" >"$agent_state"
    if "$guard" prepare; then exit 1; fi

    cp /tmp/vnet-agent-active "$agent_state"
    printf "ActiveState=inactive\nResult=success\nExecMainCode=2\nExecMainStatus=15\n" >"$stopped"
    if "$guard" prepare; then exit 1; fi
    test ! -e "$marker"

    # A marker surviving an earlier resume must not restart an inactive agent
    # after a later suspend attempt.
    printf "ActiveState=inactive\nResult=success\nExecMainCode=1\nExecMainStatus=0\n" >"$stopped"
    cp /tmp/vnet-agent-active "$agent_state"
    touch /tmp/vnet-gate-open
    if "$guard" prepare; then exit 1; fi
    cmp "$agent_state" "$stopped"
    rm /tmp/vnet-gate-open
    cp /tmp/vnet-agent-active "$agent_state"
    "$guard" prepare
    "$guard" prepare
    "$guard" resume
    cmp "$agent_state" "$stopped"
    test ! -e "$marker"

    rm /usr/bin/systemctl
    mv /usr/sbin/vnet-agent.real /usr/sbin/vnet-agent
    dpkg --remove vnet
    grep -q "^invoke stop vnet-suspend-guard.service$" /tmp/vnet-service.log
    grep -q "^invoke stop vnet-agent.service vnetd.service$" /tmp/vnet-service.log
    grep -q "^helper disable vnet-suspend-guard.service$" /tmp/vnet-service.log
    test ! -L "$guard_link"
    dpkg --install /tmp/vnet-upgrade.deb
    test -L "$guard_link"
    dpkg --remove vnet
    test -f /etc/vnet/api.token
    test -d /var/lib/vnet
    dpkg --purge vnet
    grep -q "^helper purge vnetd.service vnet-agent.service$" /tmp/vnet-service.log
    grep -q "^helper purge vnet-suspend-guard.service$" /tmp/vnet-service.log
    test ! -L "$guard_link"
    test -f /etc/vnet/api.token
    test -d /var/lib/vnet
    test "$(cat "$owners/$owner_marker")" = "$owner"
    test "$(cat "$owners/$canonical_marker")" = "$canonical_owner"
    echo "Debian package install, upgrade, remove, and purge lifecycle passed"
  '
