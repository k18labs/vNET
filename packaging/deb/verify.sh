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

guard="$root/usr/lib/vnet/vnet-suspend-guard"
guard_unit="$root/lib/systemd/system/vnet-suspend-guard.service"
test -x "$guard" || { echo "missing executable usr/lib/vnet/vnet-suspend-guard" >&2; exit 1; }
test -f "$guard_unit" || { echo "missing unit lib/systemd/system/vnet-suspend-guard.service" >&2; exit 1; }
sh -n "$guard"
if sh "$guard" || sh "$guard" prepare extra || sh "$guard" unknown; then
    echo "suspend guard accepted an invalid command" >&2
    exit 1
fi
if command -v systemd-analyze >/dev/null && command -v systemctl >/dev/null; then
    # Mirror the merged /usr layout used by newer systemd installations.
    mv "$root/lib/systemd" "$root/usr/lib/"
    rmdir "$root/lib"
    ln -s usr/lib "$root/lib"
    # Stub the implicit targets so verification can resolve the actual unit
    # and executable in a root containing no systemd base packages.
    for target in basic shutdown sleep sysinit; do
        printf '[Unit]\nDefaultDependencies=no\n' >"$root/lib/systemd/system/$target.target"
    done
    systemctl --root="$root" enable vnet-suspend-guard.service
    test -L "$root/etc/systemd/system/sleep.target.requires/vnet-suspend-guard.service"
    systemd-analyze --root="$root" verify vnet-suspend-guard.service
fi

for path in usr/bin/vnet usr/sbin/vnetd usr/sbin/vnet-agent usr/sbin/vnet-helper; do
    test -x "$root/$path" || { echo "missing executable $path" >&2; exit 1; }
done
for path in lib/systemd/system/vnetd.service lib/systemd/system/vnet-agent.service lib/systemd/system/vnet-helper.service; do
    test -f "$root/$path" || { echo "missing unit $path" >&2; exit 1; }
done
test -s "$root/usr/share/doc/vnet/copyright"
test -s "$root/usr/share/doc/vnet/third-party-licenses.html"
grep -qi 'third-party license notices' "$root/usr/share/doc/vnet/third-party-licenses.html"
grep -q 'Apache-2.0' "$root/usr/share/doc/vnet/third-party-licenses.html"
test -f "$root/etc/vnet/overlays.toml"
grep -q '/usr/sbin/vnetd ' "$root/lib/systemd/system/vnetd.service"
grep -q '/usr/sbin/vnet-agent ' "$root/lib/systemd/system/vnet-agent.service"
grep -q '^KillMode=mixed$' "$root/lib/systemd/system/vnet-agent.service"
grep -q '/usr/sbin/vnet-helper ' "$root/lib/systemd/system/vnet-helper.service"
grep -q -- '--identity-database .*--overlay-config ' "$root/lib/systemd/system/vnet-helper.service"
grep -q '^Delegate=yes$' "$root/lib/systemd/system/vnet-helper.service"
grep -q '^CapabilityBoundingSet=$' "$root/lib/systemd/system/vnetd.service"
grep -q '^AmbientCapabilities=$' "$root/lib/systemd/system/vnetd.service"
grep -q '^RestrictNamespaces=yes$' "$root/lib/systemd/system/vnetd.service"
grep -q '^ProtectKernelTunables=yes$' "$root/lib/systemd/system/vnetd.service"
for script in postinst prerm postrm; do
    sh -n "$control/$script"
done
dpkg-deb --field "$package" Package Version Architecture Depends
echo "package contents and maintainer scripts verified"
