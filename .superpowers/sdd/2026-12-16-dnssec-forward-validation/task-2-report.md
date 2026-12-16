# Task 2 report — bounded Hickory validation adapter

## Changes

- Pinned `hickory-net` and `hickory-proto` to `=0.26.4` with `dnssec-ring`; added `hickory-net` Tokio runtime support and `futures-util` for Hickory's `DnsHandle` response stream.
- Selected upstream addresses and `validate_dnssec` together through `Registry::forwarding_settings`.
- Added a Hickory `DnsHandle` adapter that uses the current bounded UDP/TCP forwarding path for both original queries and DNSSEC chain lookups. A truncated UDP response retries over TCP against that same upstream.
- Added a five second overall validation deadline, request depth 8, a 256 entry Hickory validation cache, and NSEC3 limits of 50 soft / 100 hard iterations.
- Locally validated secure records produce AD; proven insecure records are answered with AD clear; bogus or indeterminate outcomes become SERVFAIL. Upstream AD is not used. DO responses retain DNSSEC records, and non-DO responses strip DNSSEC-only records after validation. CD requests take the raw path and preserve cache bypass semantics.
- Response cache keys include validation mode; DO and CD requests bypass cache. Validated entries preserve AD on cache hits.
- Added focused tests for flag/cache behavior, validated AD cache hits, and UDP truncation fallback.

## Verification

- `rustfmt --edition 2024 crates/dns/src/server.rs` — passed.
- `git diff --check` — passed.
- Native `cargo check -p vnet-dns` — blocked by the Windows MinGW linker missing `-lgcc_eh` and `-lgcc`.
- Arch WSL (`/root/vnet-performance`, synchronized changed DNS source, manifest, and lockfile): `cargo fmt --check --manifest-path crates/dns/Cargo.toml` — passed.
- Arch WSL: `cargo test -p vnet-dns --lib` — passed, 33 passed; 0 failed; 0 ignored.

Signed-chain fixtures and end-to-end DNSSEC result proofs remain in Task 3 per plan.
