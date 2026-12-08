# Overlay Route Ownership and Safe Cleanup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prevent authorized overlay routes from shadowing protected tenant routes and remove only kernel routes that inspection identified as vNET-managed.

**Architecture:** Keep desired peer authorization separate from the identity of installed kernel routes. Carry each managed route's destination, table, device, protocol, metric, type, and scope through inspection and removal. Preflight rejects symmetric prefix overlap with protected tenant routes while treating a local WireGuard address as an owned host IP and allowing another peer's distinct host address on the same connected WireGuard subnet.

**Tech Stack:** Rust workspace, `ipnet`, Linux `ip -j route`, existing WireGuard overlay reconciler and privileged namespace integration tests.

**Spec:** `DESIGN.md` sections 6.2, 6.3, 6.4, 11.2, and 13; `docs/IMPLEMENTATION_STATUS.md` overlay and local routing status; previous plan `docs/superpowers/plans/2026-12-08-overlay-reconcile-cli.md`.

## Global Constraints

- The project license is Apache-2.0.
- Keep each network's WireGuard interface and routes inside its private router namespace; keep the underlay UDP socket in the root network namespace.
- Keep overlapping networks in separate routing and tunnel contexts.
- Validate route ownership and reject ambiguous or conflicting routes before changing kernel state.
- Do not add plaintext fallback or broaden host forwarding.

## Review Focus

- A more-specific authorized peer route must not override a protected workload or tenant route; test both containment directions and prove rejection occurs before backend mutation.
- A remote host prefix within the local WireGuard connected subnet must remain usable when it does not contain the local tunnel address; test IPv4 and IPv6.
- A remote prefix containing the local tunnel address must be rejected, including when the context uses a non-main route table.
- Deleting a tagged orphan beside a same-prefix foreign route must preserve the foreign route; test both route protocols and metrics.
- Legacy IPv4 metric-zero routes must not be deleted if a same-prefix, same-device, same-protocol candidate makes the selection ambiguous.

## File Structure

- Modify `crates/overlay/src/backend.rs` to preserve observed route identity and invoke precise route deletion.
- Modify `crates/overlay/src/reconcile.rs` to perform symmetric preflight conflict checks and pass observed route identity to cleanup.
- Modify `crates/overlay/src/tests.rs` to cover route overlap, ownership, and no-mutation behavior with the mock backend.
- Modify `crates/cli/tests/overlay_connectivity.rs` to cover Linux route inspection/deletion behavior in namespaces.
- Modify `docs/IMPLEMENTATION_STATUS.md` and `README.md` if route behavior or limitations change.

## Task 1: Preserve route ownership and reject dangerous overlap

**Files:**
- Modify: `crates/overlay/src/backend.rs`
- Modify: `crates/overlay/src/reconcile.rs`
- Test: `crates/overlay/src/tests.rs`
- Test: `crates/cli/tests/overlay_connectivity.rs`
- Modify: `README.md`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

**Interfaces:**
- Keep desired `RouteState { prefix, peer }` as the logical authorization route.
- Add an observed route identity carrying `prefix: IpNet`, `table: u32`, `device: InterfaceName`, `protocol: String`, `metric: Option<u32>`, `route_type: String`, and `scope: Option<String>`. Parse iproute2's named protocol/scope values; an omitted route type is Linux's `unicast` default.
- `Backend::remove_route` consumes the observed route identity, not only an `IpNet`.
- Newly installed vNET routes use protocol `242` and explicit metric `4242`; inspection recognizes the exact protocol and metric pair plus the supported direct unicast attributes.
- Treat configured local WireGuard addresses as owned host IPs. Reject peer prefixes containing a configured local tunnel IP, but permit a different peer `/32` or `/128` within the same connected WireGuard subnet.
- Compare desired peer prefixes symmetrically with protected routes in the target table. Exempt only the connected kernel route on the current WireGuard device that corresponds to a configured local interface address. Ordinary unicast default routes do not reserve the whole address family; terminal `blackhole` and `prohibit` defaults remain protected. Routes in separate contexts remain independent.
- For IPv4 metric-zero or omitted-metric legacy route deletion, inspect immediately before removal and fail closed if another route has the same destination, table, device, and protocol. Do not fall back to broader prefix-only deletion. Document that Linux `ip` inspection followed by deletion cannot prevent a concurrent external route change.

- [x] Add mock tests for a foreign workload `/32` overlapping an authorized remote `/24` and a protected `/24` overlapping an authorized remote `/32`; both reject before any backend mutation.
- [x] Add mock tests proving local `10.0.0.1/24` permits remote `10.0.0.2/32`, rejects remote `10.0.0.1/32` and remote `10.0.0.0/16`, with equivalent IPv6 `/64` and `/128` cases.
- [x] Add a mock test proving local-host protection applies outside route table 254 and that disjoint routes in separate contexts remain allowed.
- [x] Add integration coverage with a tagged IPv6 orphan and a foreign route sharing its prefix but using a different protocol and metric; cleanup removes only the tagged route.
- [x] Add integration coverage proving an ambiguous IPv4 metric-zero legacy route is preserved and reconciliation returns an error before deleting any candidate.
- [x] Run the targeted tests first and confirm the new regression cases fail against the old behavior.
- [x] Implement observed route identity, explicit metric 4242 for new managed routes, overlap preflight, exact deletion selectors, and ambiguity checks.
- [x] Run targeted overlay and privileged CLI integration tests, `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`, and `git diff --check`.
- [x] Update README and implementation status with route-conflict behavior and the legacy deletion race limitation.
- [x] Commit the route ownership fix and tests.

## Completion Criteria

Protected local routes and local tunnel IPs cannot be captured by remote authorizations; distinct peer hosts on a shared WireGuard subnet still work; orphan and stale route cleanup matches inspected ownership attributes; ambiguous legacy cleanup fails closed; CI passes.
