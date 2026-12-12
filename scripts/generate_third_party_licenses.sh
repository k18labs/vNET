#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="${1:?usage: generate_third_party_licenses.sh OUTPUT.html}"

command -v cargo-about >/dev/null || {
  echo "missing cargo-about 0.9.3 (install with: cargo install --locked --features cli cargo-about --version 0.9.3)" >&2
  exit 2
}
version="$(cargo about --version)"
[[ "$version" == "cargo-about 0.9.3" ]] || {
  echo "expected cargo-about 0.9.3, found: $version" >&2
  exit 2
}

cargo about generate --locked --workspace \
  --config "$repo_root/about.toml" \
  "$repo_root/about.hbs" \
  --output-file "$output"
test -s "$output"
