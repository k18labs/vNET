#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: build_release_artifact.sh VERSION OUTPUT_DIR}"
output_dir="${2:?usage: build_release_artifact.sh VERSION OUTPUT_DIR}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

case "$version" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "version must look like vMAJOR.MINOR.PATCH" >&2; exit 2 ;;
esac

mkdir -p "$output_dir"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

cd "$root"
cargo build --locked --release -p vnet-cli -p vnet-agent -p vnet-helper
target_dir="${CARGO_TARGET_DIR:-target}"

bundle="$stage/vnet-${version}-linux-x86_64"
mkdir -p "$bundle/bin" "$bundle/docs"
install -m 0755 "$target_dir/release/vnet" "$bundle/bin/vnet"
install -m 0755 "$target_dir/release/vnetd" "$bundle/bin/vnetd"
install -m 0755 "$target_dir/release/vnet-agent" "$bundle/bin/vnet-agent"
install -m 0755 "$target_dir/release/vnet-helper" "$bundle/bin/vnet-helper"
install -m 0644 LICENSE README.md DESIGN.md SECURITY.md "$bundle/"
install -m 0644 docs/API.md docs/IMPLEMENTATION_STATUS.md "$bundle/docs/"
bash "$root/scripts/generate_third_party_licenses.sh" "$bundle/docs/third-party-licenses.html"

epoch="${SOURCE_DATE_EPOCH:-}"
if [[ -z "$epoch" ]]; then
  epoch="$(git log -1 --format=%ct)"
fi
archive="$output_dir/vnet-${version}-linux-x86_64.tar.gz"
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
  -C "$stage" -cf - "vnet-${version}-linux-x86_64" | gzip -n -9 > "$archive"
(cd "$output_dir" && sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256")
