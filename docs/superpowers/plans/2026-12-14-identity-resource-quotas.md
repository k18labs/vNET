# Identity and Agent Resource Quotas Implementation Plan

**Status:** Complete

**Goal:** Bound identity-store and controller assignment cardinality while preserving revocation and cleanup semantics.

**Spec:** `docs/superpowers/specs/2026-12-14-identity-resource-quotas-design.md`

## Task 1: Identity store limits

**Files:** `crates/identity/src/lib.rs`

- [x] Add inclusive limits for identities, memberships per network, prefixes per token/membership, outstanding tokens, and retained inactive credential fingerprints.
- [x] Enforce node and membership counts inside the existing enrollment transaction; retries for an existing membership remain possible at capacity.
- [x] Enforce pending token and prefix limits transactionally; prune expired token rows before capacity checks when issuing a token.
- [x] Bound inactive credential history on credential replacement and revocation without removing an active fingerprint.
- [x] Add tests for exact-boundary acceptance, first-excess rejection, state atomicity, expired-token reclamation, and replacement/revocation behavior.

## Task 2: Remote authority assignment limit

**Files:** `crates/controller/src/lib.rs`

- [x] Add `MAX_AGENT_ASSIGNMENTS_PER_NETWORK = 1024` and a typed `StoreError`.
- [x] Count existing assignments only for a new `(node, network)` pair inside the immediate transaction, before desired-state mutation.
- [x] Permit updates to an existing assignment at capacity and count pending withdrawal assignments until they are safely removed with network cleanup.
- [x] Test exact capacity, atomic first-excess rejection, and existing assignment updates at capacity.

## Task 3: Stable API error mapping and status

**Files:** `crates/api/src/lib.rs`, `docs/IMPLEMENTATION_STATUS.md`

- [x] Map identity and controller quota errors to HTTP 409 / `resource_limit_exceeded` with resource and limit details.
- [x] Test both error families through their response conversion.
- [x] Document exact limits, revocation retention, and the remaining absence of a total database byte quota.

## Verification and publication

- [x] Run focused crate tests, `cargo test --locked --workspace`, `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, and `git diff --check`.
- [x] Reviewed and pushed implementation and documentation in commit `dde55580af15238953dd6c728812bc8c412f8d7f`; exact-head CI [run 49219118155](https://github.com/k18labs/vNET/actions/runs/49219118155) passed all 15 jobs, including Linux networking, packaging, Docker, libvirt, and the eight-job QEMU distro/family matrix.
