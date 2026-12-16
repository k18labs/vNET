# SDD ledger — plan: docs/superpowers/plans/2026-12-16-local-flow-source-attribution.md

## Setup

- Branch: `feature/manual-overlay-reconcile` (not main/master).
- BASE: `f94c48098eda0962e96a70b7ef19455ff56bc700`.
- Approved design source: `docs/superpowers/specs/2026-12-16-local-flow-source-attribution-design.md`.
- Worktree: existing dedicated feature worktree `C:/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET`.

## Preflight scan

| Tasks | Produces/consumes | Finding |
|---|---|---|
| No distinct task pair | The plan has one implementation task followed by acceptance/documentation work. | No cross-task file conflict. Acceptance consumes the observer behavior from Task 1. |
| Task 1 self-consistency | Dataplane observer generation and exact validator; tests for local source mapping, generation fencing, fallback and preservation of enforcement behavior. | Consistent. |
| Task 2 self-consistency | Live integration expectations and documentation consume the narrow local-only behavior from Task 1; remote and unmatched cases remain unknown. | Consistent. |

Ruling: This is limited to subnet-scoped local policy decisions with exact local endpoint ingress identity. That is distinct from broad attribution of unscoped or remote traffic; those remain unknown. Amend the existing audit design to make this boundary explicit, and preserve the current enforcement fingerprint and verdict behavior. Risk if this boundary is wrong: a source identity could be overstated for remote, stale or spoofed traffic; exact interface/address matching and generation fencing are mandatory.

Ruling: Cap source expansion at 64 attributed endpoints per policy and total observers at 4,096 per router. If a policy expansion would exceed the limit, preserve one unknown v1 observer for that policy. The repository caps endpoints at 1,024 per network, so this bounds rule churn while allowing a useful subnet slice; incorrect limits would only reduce attribution availability, not relax enforcement.

Ruling: If unexpanded mandatory baseline observers themselves exceed the router cap, optional capture cannot satisfy both coverage and the cap. Disable capture for that generation, clear any older observers through the capture-only path, report capture unavailable, and still apply enforcement unchanged. The integrated reconciliation path must omit NFLOG and succeed. This preserves the Design requirement that optional packet auditing cannot block enforcement/reconciliation; a wrong implementation could otherwise drop audit events or stall a dataplane revision.

## Progress

- Task 1 implementation commit `f3195fe2` received reviewer verdict: group validation does not bind exact compiled identities, and mandatory baseline observers can exceed the router cap. Implementer assigned fix round 1 from base `f3195fe2`.
- Resolved reviewer uncertainty: agent capture setup receives the node-local assignment inventory and runs only after `endpoint_state_ready` in both cached and new-revision flows.
- Whole-branch review and hosted CI/CodeQL verification follow local acceptance.

## Review loop

- Finding 1: readiness must bind installed endpoint IDs to exact compiled observer expectations and reject swapped identities or shortened groups.
- Finding 2: enforce the total observer cap even when mandatory baseline observers already exceed it; clear prior observers and disable capture, while combined reconciliation continues without capture.
- Fix round 1 from `f3195fe2` to `8da406d9`: both findings addressed. Re-review found no Critical or Important breakage.
- Task 1: minor (deferred): `decision_capture_rules_ready` was removed from the public dataplane crate API while replacing the unsafe inventory-free check with exact snapshot-aware matching. Determine whether the pre-1.0 crate export is a supported downstream contract during whole-branch review; if required, restore a deprecated fail-closed compatibility shim.

Task 1: complete (commits f94c4809..8da406d9, 2 findings addressed; one minor deferred to whole-branch review).

- Task 2 BASE: `8da406d958c13865c02707d52a5e21ae42d6fa52`.
- Task 2 brief: `.superpowers/sdd/2026-12-16-local-flow-source-attribution/task-2-brief.md`.


## Task 2 acceptance

The local and helper kernel NFLOG paths require the exact current endpoint ID for eligible subnet-scoped flows. A routed unmanaged local source and a remote-only subnet-policy source on node B retain unknown attribution. The same-address replacement collector regression passed for queued allow and deny events. Focused tests, the three privileged scripts, formatting, workspace Clippy and workspace tests passed. See `task-2-report.md` for commands, execution details and scope. The remote PR branch and hosted CI remain with the coordinating agent.
