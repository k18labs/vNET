#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
output_dir="${1:-$repo_root/target/packages}"
target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
[[ "$target_dir" = /* ]] || target_dir="$repo_root/$target_dir"
architecture="$(dpkg --print-architecture)"
case "$architecture" in
  amd64|arm64) ;;
  *) echo "unsupported Debian architecture: $architecture (expected amd64 or arm64)" >&2; exit 2 ;;
esac

version="$(awk -F '"' '/^version = / { print $2; exit }' "$repo_root/Cargo.toml" | tr -d '\r')"
[[ -n "$version" ]] || { echo "could not read workspace version" >&2; exit 2; }

cargo build --locked --release --manifest-path "$repo_root/Cargo.toml" \
  -p vnet-cli -p vnet-agent -p vnet-helper

stage="$(mktemp -d "${TMPDIR:-/tmp}/vnet-deb.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
root="$stage/root"
mkdir -p \
  "$root/DEBIAN" "$root/usr/bin" "$root/usr/sbin" "$root/usr/lib/vnet" \
  "$root/lib/systemd/system" "$root/etc/default" "$root/etc/vnet" "$root/usr/share/doc/vnet"
install -m 0755 "$target_dir/release/vnet" "$root/usr/bin/vnet"
install -m 0755 "$target_dir/release/vnetd" "$root/usr/sbin/vnetd"
install -m 0755 "$target_dir/release/vnet-agent" "$root/usr/sbin/vnet-agent"
install -m 0755 "$target_dir/release/vnet-helper" "$root/usr/sbin/vnet-helper"
install -m 0755 "$repo_root/deploy/systemd/vnet-suspend-guard" "$root/usr/lib/vnet/vnet-suspend-guard"
install -m 0644 "$repo_root"/deploy/systemd/*.service "$root/lib/systemd/system/"
install -m 0644 "$repo_root/LICENSE" "$root/usr/share/doc/vnet/copyright"
bash "$repo_root/scripts/generate_third_party_licenses.sh" "$root/usr/share/doc/vnet/third-party-licenses.html"
install -m 0644 "$repo_root/deploy/systemd/vnetd.env.example" "$root/etc/default/vnetd"
install -m 0644 "$repo_root/deploy/systemd/vnet-agent.env.example" "$root/etc/default/vnet-agent"
install -m 0644 "$repo_root/deploy/systemd/vnet-helper.env.example" "$root/etc/default/vnet-helper"
install -m 0644 "$repo_root/deploy/overlays.toml.example" "$root/etc/vnet/overlays.toml"

installed_kib="$(du -sk "$root" | cut -f1)"
cat >"$root/DEBIAN/control" <<EOF
Package: vnet
Version: $version
Section: net
Priority: optional
Architecture: $architecture
Installed-Size: $installed_kib
Maintainer: K18Labs
Homepage: https://github.com/k18labs/vNET
Depends: adduser, conntrack, iproute2, nftables, util-linux, wireguard-tools
Recommends: systemd
Description: Self-hosted virtual networking for Linux
 vNET provides isolated Linux networks, policy enforcement, private DNS,
 encrypted WireGuard overlays, and a self-hosted management API.
 This package is experimental and does not imply production readiness.
EOF
cat >"$root/DEBIAN/conffiles" <<'EOF'
/etc/default/vnetd
/etc/default/vnet-agent
/etc/default/vnet-helper
/etc/vnet/overlays.toml
EOF
install -m 0755 "$repo_root/packaging/deb/postinst" "$root/DEBIAN/postinst"
install -m 0755 "$repo_root/packaging/deb/prerm" "$root/DEBIAN/prerm"
install -m 0755 "$repo_root/packaging/deb/postrm" "$root/DEBIAN/postrm"

mkdir -p "$output_dir"
package="$output_dir/vnet_${version}_${architecture}.deb"
dpkg-deb --root-owner-group --build "$root" "$package" >/dev/null
echo "$package"
