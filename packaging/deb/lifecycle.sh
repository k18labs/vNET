#!/usr/bin/env bash
set -euo pipefail

package="${1:?usage: lifecycle.sh path/to/vnet_package.deb}"
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
package="$(realpath "$package")"
test -f "$package"

docker run --rm \
  -v "$package:/tmp/vnet.deb:ro" \
  debian:bookworm-slim \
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
        printf "inactive\n" >"$state"
        ;;
    "start vnet-agent.service")
        test ! -e /tmp/vnet-migration-start-fails
        if [ ! -e /tmp/vnet-migration-start-skipped ]; then printf "active\n" >"$state"; fi
        ;;
    daemon-reload) ;;
    *) exit 2 ;;
esac
STUB
    chmod 0755 /usr/bin/systemctl
    printf "active\n" >/tmp/vnet-migrating-agent-state
    touch /tmp/vnet-migration-start-fails
    if dpkg --install --force-confold /tmp/vnet-upgrade.deb; then
        echo "package upgrade succeeded before the migrated agent restarted" >&2
        exit 1
    fi
    test ! -e "$legacy"
    test "$(cat "$owners/$owner_marker")" = "$owner"
    test "$(cat "$owners/$canonical_marker")" = "$canonical_owner"
    test "$(cat /tmp/vnet-migrating-agent-state)" = inactive
    restart_pending=/var/lib/vnet-agent/restart-after-owner-migration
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
    touch /tmp/vnet-migration-start-skipped
    if dpkg --configure vnet; then
        echo "package configure succeeded after a skipped agent start" >&2
        exit 1
    fi
    test -f "$restart_pending"
    rm /tmp/vnet-migration-start-skipped
    dpkg --configure vnet
    test "$(cat /tmp/vnet-migrating-agent-state)" = active
    test ! -e "$restart_pending"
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
