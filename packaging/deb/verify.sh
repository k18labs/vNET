#!/usr/bin/env bash
set -euo pipefail

package="${1:?usage: verify.sh path/to/vnet_package.deb}"
command -v dpkg-deb >/dev/null
stage="$(mktemp -d "${TMPDIR:-/tmp}/vnet-deb-check.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
root="$stage/root"
control="$stage/control"
mkdir "$root" "$control"
dpkg-deb --extract "$package" "$root"
dpkg-deb --control "$package" "$control"

for path in usr/bin/vnet usr/sbin/vnetd usr/sbin/vnet-agent usr/sbin/vnet-helper; do
    test -x "$root/$path" || { echo "missing executable $path" >&2; exit 1; }
done
for path in lib/systemd/system/vnetd.service lib/systemd/system/vnet-agent.service lib/systemd/system/vnet-helper.service; do
    test -f "$root/$path" || { echo "missing unit $path" >&2; exit 1; }
done
test -s "$root/usr/share/doc/vnet/copyright"
test -f "$root/etc/vnet/overlays.toml"
grep -q '/usr/sbin/vnetd ' "$root/lib/systemd/system/vnetd.service"
grep -q '/usr/sbin/vnet-agent ' "$root/lib/systemd/system/vnet-agent.service"
grep -q '/usr/sbin/vnet-helper ' "$root/lib/systemd/system/vnet-helper.service"
grep -q -- '--identity-database .*--overlay-config ' "$root/lib/systemd/system/vnet-helper.service"
grep -q '^CapabilityBoundingSet=$' "$root/lib/systemd/system/vnetd.service"
grep -q '^AmbientCapabilities=$' "$root/lib/systemd/system/vnetd.service"
grep -q '^RestrictNamespaces=yes$' "$root/lib/systemd/system/vnetd.service"
grep -q '^ProtectKernelTunables=yes$' "$root/lib/systemd/system/vnetd.service"
for script in postinst prerm postrm; do
    sh -n "$control/$script"
done
dpkg-deb --field "$package" Package Version Architecture Depends
echo "package contents and maintainer scripts verified"
