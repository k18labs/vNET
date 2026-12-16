# Forwarded DNS Cache Implementation Plan

**Goal:** Add a bounded, TTL-correct, network-scoped cache for explicitly forwarded DNS answers.

**Architecture:** Each `AuthoritativeServer` owns a private cache in its listener task. `build_response` checks the current registry for local authority or an explicit forwarding suffix before consulting the cache. Only complete eligible upstream replies are stored. Registry replacement clears the cache under the existing serialized owner control loop before acknowledging the replacement.

**Spec:** [2026-12-16-forwarded-dns-cache-design.md](../specs/2026-12-16-forwarded-dns-cache-design.md)

## Constraints

- Keep the cache network-local and in memory only.
- Preserve DNS ID/question matching, explicit suffix authorization, transport behavior, UDP EDNS limits, and TCP bounds.
- Do not trust upstream AD or cache DNSSEC DO requests.
- Use monotonic time and respect positive TTL / RFC 2308 negative TTL.
- Keep cache locks out of network I/O and response encoding.
- License remains Apache-2.0.

## Tasks

### 1. Cache model and eligibility

- [x] Add cache key, entry, TTL eligibility, TTL aging, bounded storage, expiry, and LRU eviction helpers.
- [x] Add a monotonic clock seam for deterministic tests.
- [x] Reject truncated, oversized, zero-TTL, error, malformed, mismatched, and DNSSEC DO responses.

### 2. Server integration and invalidation

- [x] Give each DNS server one cache instance and consult it only for currently authorized forwarded questions.
- [x] Insert eligible upstream results after response validation; encode both hits and misses with existing transport limits.
- [x] Clear cache state synchronously on validated registry replacement before acknowledgment.

### 3. Unit and privileged acceptance

- [x] Cover positive TTL hit/aging/expiry, TTL zero, negative SOA TTL, cache generation isolation, capacity/byte eviction, and ineligible response classes.
- [x] Cover cached-answer UDP EDNS truncation and TCP frame bounds through the existing encode path; cache hits reconstruct request-specific ID, question, RD, and EDNS response state.
- [x] Extend DNS forwarding namespace acceptance to count upstream requests across repeated lookups and registry replacement.
- [x] Run DNS unit tests, workspace formatting and Clippy, and privileged DNS forwarding acceptance. The namespace fixture passed with repeated UDP/TCP lookup suppression and post-replacement refetch; final TTL/generation refinements then passed all 29 DNS unit tests and workspace Clippy. A redundant final rebuild/integration rerun was stopped after its linkers remained active for more than nine minutes.
- [x] Update `docs/IMPLEMENTATION_STATUS.md` with the then-current evidence. DNSSEC was later implemented separately as opt-in forwarding; see [its design](../specs/2026-12-16-dnssec-forward-validation-design.md).

### 4. Publish

- [ ] Review staged paths, commit, push `feature/manual-overlay-reconcile`, update draft PR #1, and verify CI for the pushed head.
