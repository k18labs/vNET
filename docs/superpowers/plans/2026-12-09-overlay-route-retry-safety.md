# Overlay Route Retry Safety Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ensure legacy IPv4 route ambiguity is detected regardless of TOS or nexthop attributes and preserve cleanup ownership evidence when peer revocation stops on a route conflict.

**Architecture:** Keep the current fail-closed overlay route deletion model. Expand the IPv4 metric-zero candidate scan to include all same destination/table/device/protocol rows, even when TOS or nexthop selection differs. For interrupted legacy cleanup, retain a verifiable cleanup record in the root-owned interface ownership metadata; each retry must inspect current route identity and recheck kernel deletion selectors before removing anything.

**Tech Stack:** Rust workspace, Linux `ip -j route`, serde JSON ownership receipts, existing mock and privileged namespace tests.

**Spec:** `DESIGN.md` sections 4.4, 6.2–6.4, 11.2, and 13; `.superpowers/sdd/2026-12-08-overlay-route-ownership/final-review-findings.md`.

## Global Constraints

- The project license is Apache-2.0.
- Keep route inspection and mutation inside the target router namespace.
- Validate route ownership and reject ambiguous or conflicting routes before destructive route changes.
- Revoke peer permissions before route cleanup; a retry must not forget cleanup ownership after partial failure.
- Keep the privileged ownership record root-owned, namespace-bound, and interface-object-bound.

## Review Focus

- Same-prefix legacy IPv4 candidates with different TOS remain ambiguous under metric-zero deletion; test direct and nexthop candidates.
- Peer removal followed by a route conflict preserves an ownership claim that a later reconcile can use.
- Cleanup record replay after route identity changes preserves the changed/foreign route.
- Malformed or namespace-mismatched cleanup records fail closed.
- A retry after successful cleanup removes the cleanup record and is idempotent.

## File Structure

- Modify `crates/overlay/src/backend.rs` to separate broad IPv4 legacy ambiguity matching from selector filters.
- Modify `crates/overlay/src/backend/ownership.rs` to persist and validate pending legacy cleanup identities in the existing trusted ownership record.
- Modify `crates/overlay/src/reconcile.rs` to carry cleanup intent through conflict failures and clear it only after verified cleanup.
- Modify `crates/overlay/src/tests.rs` for ambiguity and retry behavior.
- Modify `crates/cli/tests/overlay_connectivity.rs` for privileged Linux route-selection and retry behavior.

## Task 1: Fix wildcard metric ambiguity matching

**Files:**
- Modify: `crates/overlay/src/backend.rs`
- Test: `crates/overlay/src/tests.rs`
- Test: `crates/cli/tests/overlay_connectivity.rs`

**Interfaces:** Preserve `inspect_routes(text, context, default, owners, state)` and `ObservedRoute` public shape.

- [x] Add a regression with a legacy metric-zero direct route plus a same destination/table/device/protocol candidate whose TOS differs; assert `ambiguous_routes` contains the managed legacy route and reconcile does no mutation.
- [x] Add a nexthop candidate regression matching Linux `ip route del` wildcard-metric selector behavior.
- [x] Run the focused Rust test and confirm it fails for the expected missing ambiguity.
- [x] Change inspection to build a broad candidate set for legacy IPv4 wildcard-metric matching before tagged-route TOS/nexthop qualifier filtering.
- [x] Run focused unit and privileged namespace tests; verify competing routes remain untouched.
- [x] Commit as `fix(overlay): reject broad legacy IPv4 delete ambiguity`.

## Task 2: Preserve legacy route cleanup ownership across retries

**Files:**
- Modify: `crates/overlay/src/backend.rs`
- Modify: `crates/overlay/src/backend/ownership.rs`
- Modify: `crates/overlay/src/reconcile.rs`
- Test: `crates/overlay/src/tests.rs`
- Test: `crates/cli/tests/overlay_connectivity.rs`

**Interfaces:** Extend the private versioned ownership JSON record with pending cleanup route identities. Do not change the public `Backend` trait unless tests demonstrate no safe private implementation.

- [x] Add a mock regression: revoke a peer, encounter a protected-route conflict, then retry after removing the conflict and verify the owned legacy route is removed.
- [x] Run the regression and confirm it fails because route ownership is lost after peer removal.
- [x] Persist verified stale legacy route identities before peer removal; bind entries to the current ownership receipt and namespace/interface identity.
- [x] On inspection/retry, use saved entries only as candidate ownership evidence, then refresh full route state and deletion-selector ambiguity immediately before removal.
- [x] Remove entries only after successful cleanup or confirmed route absence; reject malformed records without mutation.
- [x] Add a privileged namespace test for peer revocation, conflict, retry cleanup, preservation of a route modified between attempts, and rejection of a namespace-mismatched receipt before mutation.
- [x] Run focused unit and privileged namespace tests, then the overlay package and integration checks. The new namespace-mismatch regression failed in a negative control with the target-namespace check removed and passed with the check restored in privileged Debian 12 Docker on WSL2.
- [x] Commit as `fix(overlay): retain cleanup ownership across retries`.

## Completion

- [x] Review both commits against all Review Focus cases and `DESIGN.md` constraints; an independent read-only audit confirmed the route ambiguity and retry ownership fixes and identified the missing namespace-mismatch test added above.
- [x] Update the SDD ledger and implementation status.
- [x] Push the feature branch and confirm hosted CI passes before proceeding to the next vNET milestone. PR head `4e25ace5`; hosted CI run [48979623017](https://github.com/k18labs/vNET/actions/runs/48979623017) passed all Rust, package, Docker, Linux networking, libvirt, and eight QEMU distro/IP-family jobs.
