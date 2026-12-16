# DNSSEC Forward Validation Implementation Plan

**Design:** `docs/superpowers/specs/2026-12-16-dnssec-forward-validation-design.md`

## Task 1: Versioned forwarding policy and snapshot

**Files:** `crates/core/src/lib.rs`, `crates/dns/src/lib.rs`, `crates/dns/src/control.rs`, `crates/dataplane/src/lib.rs`, and `docs/openapi-v1.json`.

- Add the backward-compatible per-forwarding-rule validation flag, defaulting false.
- Carry validation mode through immutable registry snapshots and most-specific suffix selection.
- Keep the checked-in OpenAPI schema parity.

## Task 2: Bounded Hickory validation adapter

**Files:** `crates/dns/Cargo.toml`, workspace `Cargo.lock`, `crates/dns/src/server.rs`, focused DNS unit tests.

- Pin Hickory `hickory-net` and `hickory-proto` to the reviewed fixed release and enable only the `dnssec-ring` feature.
- Implement the Hickory `DnsHandle` adapter over current bounded upstream UDP/TCP forwarding, including UDP truncation fallback to TCP and validation-chain lookups to the same configured upstream set.
- Apply explicit overall time, query-depth, cache-size and NSEC3 work bounds.
- Map Secure/Insecure/Bogus/Indeterminate results to response AD/rcode behavior without consulting upstream AD.
- Preserve DO/CD semantics and cache only the correct validated response; fix CD cache-hit bypass and preserve AD on secure cache hits.

## Task 3: Acceptance and documentation

**Files:** `tests/integration/private_dns.sh`, deterministic DNS fixtures/tests, `README.md`, `docs/API.md`, `docs/IMPLEMENTATION_STATUS.md`.

- Add signed test-zone fixtures for positive, negative, insecure, bogus, and expired records.
- Keep validator unit fixtures offline: use a mock Hickory `DnsHandle` with a test-only trust anchor and fixed test keys; include every DNSKEY/DS response needed by the chain. Do not depend on public DNS. Build bogus data by mutating an RRset after signing and keep expired RRSIG times fixed in the past.
- Verify IPv4/IPv6, UDP/TCP, chain lookup, timeout, failure-closed, DO/CD, AD, cache, and private-zone behavior.
- Update instructions and status with the exact validated Hickory release and measured scope.
- Run focused crate tests, workspace checks, DNS integration, and CI parity/security jobs.

## Completion

- [x] Task 1 adds the default-false per-rule setting through configuration, immutable registry snapshots, and OpenAPI.
- [x] Task 2 adds Hickory 0.26.4 validation, transaction/depth/NSEC3/cache bounds, UDP truncation fallback, proof mapping, and cache/CD/DO semantics. Focused WSL tests cover flag handling, negative proofs, explicit DNSSEC RR queries, cache behavior, and truncation fallback.
- [x] Offline signed fixtures use a fixed test-only Ed25519 key and cover secure positive data, secure NXDOMAIN/NODATA, insecure delegation, a mutated RRset, and expired signatures.
- [x] Local mock-upstream tests exercise chain fetches through the vNET forwarding adapter over IPv4/IPv6 UDP/TCP, upstream AD spoofing, DO record visibility, CD raw forwarding, and missing-chain fail-closed behavior.
- [x] Exercise secure NXDOMAIN/NODATA through the production validation adapter and signed NSEC3 proofs above the soft and hard iteration bounds; insecure proofs clear AD and hard-limit proofs return SERVFAIL.
- [x] Deterministic pending-future and slow-chain-request regressions verify the production validation-deadline wrapper cancels stalled validation work within its configured bound.
- [x] Mock-upstream signed traffic passes through the response cache, preserves AD on a hit, and misses after the registry generation changes.
- [x] An ignored WSL acceptance passed against `1.1.1.1:53`, validating `example.com` through the production adapter with Hickory's bundled root anchor. It is excluded from deterministic CI because it depends on public DNS.
- [x] Manual privileged WSL acceptance passed through actual vNET router/workload namespaces for IPv4 and IPv6 DNS clients over UDP/TCP. It validates through the bundled root anchor, observes DNSKEY chain fetches, and checks CD clears AD; its public DNS relay keeps it out of deterministic CI.
- [x] A four-thread DNSSEC stress regression runs 256 no-cache validations against signed child-zone NSEC3 negative proofs at the 50-iteration soft limit; all complete within a 10-second test budget.
- [x] The production five-second deadline is exercised through the configured UDP forwarding adapter: a signed A answer succeeds through a fourth upstream after three blackholes, then DNSKEY chain fallback stalls and validation fails closed in 5.03 seconds.
- [x] Local `cargo audit --deny warnings`, the pinned `cargo-about` license report, DNS crate tests, Clippy, formatting, and workspace tests passed.
- [x] Verify the complete hosted CI matrix on the latest implementation head. All checks and eight QEMU distro/family scenarios passed in exact-head [run 49857979919](https://github.com/k18labs/vNET/actions/runs/49857979919); the initial Ubuntu 22.04 IPv4 suspend timeout passed on isolated same-head rerun.
- [x] Keep DNSSEC opt-in per forwarding suffix and commit/push the adapter acceptance updates; the changes are included in the current PR head.
