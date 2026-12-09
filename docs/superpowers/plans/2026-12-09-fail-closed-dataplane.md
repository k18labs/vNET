# Fail-Closed Dataplane Reconciliation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ensure router forwarding is disabled during dataplane changes and becomes enabled only after the desired firewall and endpoint state have been installed successfully.

**Architecture:** Validate the entire desired endpoint set before changing kernel state. Under the existing network writer lock, disable IPv4 and IPv6 forwarding in the private router namespace, install the complete desired nftables policy, reconcile endpoint links and DNS, then enable forwarding last. Any error after quarantine leaves forwarding disabled; host forwarding remains untouched.

**Tech Stack:** Rust workspace, Linux network namespaces, `ip`, `sysctl`, nftables, existing dataplane integration tests.

**Spec:** `DESIGN.md` sections 4.4, 6.4, 11.2, 11.3, and 13; `docs/IMPLEMENTATION_STATUS.md` dataplane status.

## Global Constraints

- The project license is Apache-2.0.
- Host forwarding sysctls must never be changed; only the private router namespace is modified.
- Default-deny policy and anti-spoof protections remain active.
- Missing firewall enforcement disables affected forwarding paths.
- Partial deployment isolates incomplete endpoints and never enables unfiltered forwarding.
- Continue using the per-network writer lock for dataplane mutation.

## Review Focus

- Invalid endpoint/network/subnet or duplicate transit input is rejected before namespace/sysctl mutation.
- Failure applying the nftables transaction leaves both address-family forwarding sysctls disabled.
- A preexisting `inet vnet` table with missing or altered base-chain hooks cannot be mistaken for an enforced firewall.
- Invalid endpoint data produces no namespace or forwarding side effects.
- Failure reconciling a link or DNS after policy installation leaves both forwarding sysctls disabled.
- Successful reconciliation enables forwarding only after nftables, endpoint links and DNS are ready.
- Failure while enabling the second address family rolls the first family back to disabled.
- Reconciliation failure does not modify host-root forwarding sysctls.

## File Structure

- Modify `crates/dataplane/src/lib.rs` to prevalidate all endpoint inputs, establish forwarding quarantine, and order policy/link/DNS work before forwarding activation.
- Add or extend inline unit/privileged tests in `crates/dataplane/src/lib.rs` to inject a firewall failure and assert safe forwarding state.
- Modify `docs/IMPLEMENTATION_STATUS.md` to record the verified failure behavior.

## Task 1: Stage firewall and endpoints before enabling forwarding

**Files:**
- Modify: `crates/dataplane/src/lib.rs`
- Test: `crates/dataplane/src/lib.rs`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

**Interfaces:** Keep the public `reconcile(config, endpoints)` signature and existing lock boundary. Add no new dependencies unless the test harness proves one is required.

- [ ] Add privileged regressions for an injected nftables failure, malformed endpoint with no namespace/sysctl side effects, and a preexisting `inet vnet` table whose base hooks/default-drop policies were altered.
- [ ] Run the focused privileged test against the current implementation and confirm it fails because forwarding is enabled before firewall installation.
- [ ] Validate every endpoint's network, subnet, transit allocation and unique transit address before namespace or sysctl mutation.
- [ ] Set both router forwarding sysctls to zero before firewall/link/DNS changes.
- [ ] Rebuild the dedicated `inet vnet` table, base-chain hooks, drop policies, and complete ruleset in one nftables transaction before creating or bringing up endpoint links; reconcile links and DNS while forwarding remains disabled.
- [ ] Enable both forwarding sysctls only after every prior stage succeeds; if either enable fails, roll both back to disabled and preserve fail-closed state.
- [ ] Run focused unit/privileged tests, the workspace suite, formatting and Clippy; update status evidence.
- [ ] Commit as `fix(dataplane): stage policy before enabling forwarding`.

## Completion

- [ ] Independently review command ordering and failure behavior against all Review Focus cases.
- [ ] Push the feature branch and confirm hosted CI passes before starting the agent drift-repair milestone.
