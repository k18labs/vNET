# Controller Resource Quotas Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans or superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Bound controller network and per-network configuration growth with atomic rejection and explicit API errors.

**Architecture:** `vnet-core::validate_config` enforces per-network collection limits for all callers. `vnet-controller::Store::apply_config` enforces the active-network limit inside its immediate SQLite transaction. The API maps both to stable resource-limit responses, and implementation status documents the limits and excluded history retention.

**Tech Stack:** Rust workspace, `thiserror`, SQLite transactions, Axum API tests.

**Spec:** `docs/superpowers/specs/2026-12-14-controller-resource-quotas-design.md`

## Global Constraints

- Active or pending-removal network records per controller: 1,024.
- Subnets per network: 256.
- Same-network policies per network: 1,024.
- Peering policies per network: 1,024.
- Combined gateway ingress and egress rules per network: 1,024.
- Ports per policy or egress rule: 1,024.
- Existing endpoint limit remains 1,024 per network.
- Do not add dependencies; retain Apache-2.0 licensing.

## Review Focus

- Replacing a network when the controller is at capacity must succeed without consuming a second slot.
- A rejected over-capacity insert or config replacement must not change config, revision, or dependent authority state.
- Exactly-at-limit configs must pass while the first excess item fails with the correct resource and limit.
- API and CLI writes must share core validation; HTTP-only request-size checks are not the enforcement boundary.
- Gateway ingress and egress share one combined rule limit, so neither can bypass the cap by using the other list.

---

### Task 1: Shared configuration limits

**Files:**
- Modify: `crates/core/src/lib.rs`
- Test: `crates/core/src/lib.rs` unit tests

**Interfaces:**
- Produce public constants for each per-network limit and `ValidationError::ResourceLimitExceeded { resource: &'static str, limit: usize }`.
- `validate_config(&NetworkConfig)` returns the typed error when a collection exceeds its limit.

- [x] Add `config_limits_accept_boundary_and_reject_first_excess_for_each_collection`, asserting each list passes at its limit and returns the expected resource and limit at limit plus one.
- [x] Run `cargo test --locked -p vnet-core config_limits_accept_boundary_and_reject_first_excess_for_each_collection` and confirm it fails because the limits are not enforced.
- [x] Add the constants and check limits at the start of `validate_config`, before pairwise subnet validation or other per-item work. Count gateway ingress and egress together; cap port selectors for local policy, peering policy, and egress rules.
- [x] Re-run the focused core test and require it to pass.

### Task 2: Atomic controller network limit

**Files:**
- Modify: `crates/controller/src/lib.rs`
- Test: `crates/controller/src/lib.rs` unit tests

**Interfaces:**
- Produce `MAX_NETWORKS: usize = 1024` and `StoreError::NetworkLimitExceeded { limit: usize }`.
- `Store::apply_config` counts active `networks` plus pending `removed_networks` rows only for a new network, inside its existing immediate transaction.

- [x] Add `network_limit_rejects_new_network_atomically_but_allows_replacement_at_limit`, filling the store to the limit, asserting the next insert fails, asserting the rejected name is absent and its revision was not created, and asserting an existing network can still be replaced.
- [x] Run `cargo test --locked -p vnet-controller network_limit_rejects_new_network_atomically_but_allows_replacement_at_limit` and confirm it fails because the cap is not enforced.
- [x] Add the new-network count check after reading the existing row/revision and before any desired-state changes or insertion; leave existing-network updates available at capacity.
- [x] Re-run the focused controller test and require it to pass.

### Task 3: API errors and operator status

**Files:**
- Modify: `crates/api/src/lib.rs`
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Test: `crates/api/src/lib.rs` unit tests

**Interfaces:**
- Network collection exhaustion returns HTTP 409 and error code `resource_limit_exceeded`.
- Per-network config quota exhaustion returns HTTP 422 and error code `resource_limit_exceeded`; both messages identify the resource and limit.

- [x] Add `resource_limits_use_stable_conflict_and_unprocessable_errors`, asserting status, error code, and message for both network-count and config-validation errors.
- [x] Run `cargo test --locked -p vnet-api resource_limits_use_stable_conflict_and_unprocessable_errors` and confirm it fails because these errors are not mapped yet.
- [x] Map the two error variants to the specified statuses and stable code, then document exact limits, atomic rejection, existing endpoint cap, and bounded history/tombstone behavior in `docs/IMPLEMENTATION_STATUS.md`.
- [x] Re-run the focused API test and require it to pass.
- [x] Run `cargo test --locked -p vnet-core -p vnet-controller -p vnet-api`.
- [x] Run `cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets -- -D warnings`.

## Completion Review

Confirm the implementation has no dependency changes, checks occur before database commit, exact-boundary and first-excess behavior is tested for every list, existing-network replacement works at capacity, and the documented limits match exported constants. Run `git diff --check` and review the staged paths before committing.


### Follow-up: Bound authority snapshot retention safely

- [x] Count pending network tombstones against controller network capacity until acknowledgment.
- [x] Prune authority snapshots after publication and grant pruning, preserving the current revision, retained-grant revisions, and latest-status revisions.
- [x] Test pending-removal capacity recovery and authority snapshot retention.
- [x] Run final controller and workspace tests, formatting, Clippy, and diff checks.
- [ ] Push and verify CI.
