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

    cat >/usr/bin/deb-systemd-helper <<"STUB"
#!/bin/sh
printf "helper %s\\n" "$*" >>/tmp/vnet-service.log
STUB
    cat >/usr/bin/deb-systemd-invoke <<"STUB"
#!/bin/sh
printf "invoke %s\\n" "$*" >>/tmp/vnet-service.log
STUB
    chmod 0755 /usr/bin/deb-systemd-helper /usr/bin/deb-systemd-invoke
    dpkg --install /tmp/vnet.deb
    grep -q "^helper enable vnetd.service vnet-agent.service$" /tmp/vnet-service.log
    grep -q "^invoke start vnetd.service vnet-agent.service$" /tmp/vnet-service.log

    test "$(getent group vnet-operators | cut -d: -f1)" = vnet-operators
    id vnet-operator >/dev/null
    operator_uid="$(id -u vnet-operator)"
    operator_gid="$(getent group vnet-operators | cut -d: -f3)"
    test "$(stat -c %a:%U:%G /var/lib/vnet)" = "2770:root:vnet-operators"
    test "$(stat -c %a:%U:%G /etc/vnet)" = "700:vnet-operator:vnet-operators"
    test "$(stat -c %a:%U:%G /var/lib/vnet-agent)" = "700:root:root"
    test "$(stat -c %a:%U:%G /etc/vnet/api.token)" = "600:vnet-operator:vnet-operators"
    test "$(wc -c </etc/vnet/api.token)" -eq 65
    grep -q "^VNET_OPERATOR_GID=${operator_gid}$" /etc/default/vnetd
    grep -q "^VNET_OPERATOR_UID=${operator_uid}$" /etc/default/vnet-helper

    printf "local token\n" >/etc/vnet/api.token
    chmod 0640 /etc/default/vnetd
    printf "# site managed\n" >>/etc/default/vnetd
    dpkg-deb --raw-extract /tmp/vnet.deb /tmp/vnet-upgrade
    old_version="$(dpkg-deb --field /tmp/vnet.deb Version)"
    sed -i "s/^Version: .*/Version: ${old_version}+1/" /tmp/vnet-upgrade/DEBIAN/control
    dpkg-deb --build --root-owner-group /tmp/vnet-upgrade /tmp/vnet-upgrade.deb >/dev/null
    dpkg --install --force-confold /tmp/vnet-upgrade.deb
    test "$(cat /etc/vnet/api.token)" = "local token"
    grep -q "^# site managed$" /etc/default/vnetd
    test "$(stat -c %a:%U:%G /etc/vnet/api.token)" = "600:vnet-operator:vnet-operators"
    grep -q "^helper update-state vnetd.service vnet-agent.service$" /tmp/vnet-service.log
    grep -q "^invoke try-restart vnetd.service vnet-agent.service$" /tmp/vnet-service.log

    dpkg --remove vnet
    grep -q "^invoke stop vnet-agent.service vnetd.service$" /tmp/vnet-service.log
    test -f /etc/vnet/api.token
    test -d /var/lib/vnet
    dpkg --purge vnet
    grep -q "^helper purge vnetd.service vnet-agent.service$" /tmp/vnet-service.log
    test -f /etc/vnet/api.token
    test -d /var/lib/vnet
    echo "Debian package install, upgrade, remove, and purge lifecycle passed"
  '
