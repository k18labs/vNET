# Local WireGuard Reconciliation Watcher Design

**Status:** Approved; implementation complete, privileged acceptance partial
**Date:** 2026-12-14

## Intent

Automatically repair explicitly configured local WireGuard overlays after helper startup, identity changes, kernel drift, or transient command failures. Today, operators must run `vnet overlay reconcile` after changes even though the root-owned helper already has the validated profile, identity store, and lock-protected reconciler.

## Approaches

1. **Opt-in watcher inside `vnet-helper` (recommended):** run startup and periodic reconciliations for profiles that explicitly enable automation. This reuses the root-owned helper, ownership receipts, network writer lock, publication lock, and identity checks without adding a service.
2. **Separate overlay daemon:** cleanly isolates the loop, but adds another privileged service, lifecycle, packaging and failure mode while needing the same profile and locking code.
3. **Keep reconciliation manual:** makes no behavior change, but leaves restart, drift and transient-failure recovery to operators.

## Goals

- An overlay profile explicitly opts into automatic reconciliation; manual profiles retain the current command-driven behavior.
- Reconcile enabled profiles immediately after helper startup and periodically while the helper is running.
- Retry transient failures with per-profile exponential backoff capped at a fixed maximum; one failing profile must not prevent other profiles from progressing.
- Continue using `Service::reconcile_overlay` authorization and lock ordering. Never read identity authorization and mutate kernel state outside the network writer and publication locks.
- Repair missing or drifted owned devices, peer state, routes, MTU and addresses. On membership or key revocation, retire only the interface whose ownership receipt proves the configured identity.
- Coordinate network deletion with overlay retirement so the helper does not strand a live owned tunnel or route.
- Do not write an audit record for a successful no-op poll. Record automatic repair and failure attempts with a service actor and a typed operation, without recording keys, endpoints, or other secrets.
- Keep the worker scoped to the helper process lifecycle, stop and join it on SIGTERM/SIGINT, and log bounded, safe diagnostics. Graceful shutdown leaves the receipt-owned tunnel installed; it does not retire desired overlay state.

## Non-goals

- Replacing remote-agent controller authority or lease behavior.
- Creating overlay profiles, identities, keys, or public UDP endpoints automatically.
- Enabling automatic reconciliation for profiles that do not opt in.
- Adding a new daemon, control API, or public listener.
- Claiming physical multi-host acceptance; the existing two-guest QEMU coverage remains virtualized.

## Proposed behavior

Add an `automatic_reconcile` boolean to each root-owned overlay profile, defaulting to `false`. For profiles set to `true`, the helper starts one bounded background worker after it has recovered local workload sessions and before accepting requests. The worker runs an immediate pass, then periodic passes. Each profile is reconciled independently; failures are rate-limited and retried with capped backoff, reset after success. The existing manual CLI action remains available and uses its current request and audit path.

Refactor the overlay path to report whether it repaired or retired state. A worker pass inspects the exact owned interface and routes under the same locks, then applies the desired identity-authorized config. It records a durable audit attempt only when drift requires a repair, membership/key revocation retires owned state, network removal retires the profile's owned device, or reconciliation fails. No-op passes do not consume audit quota.

Network deletion must retire a configured overlay while the existing network writer and publication locks are held, before deleting its router namespace. Retirement uses the ownership receipt and configured identity to refuse foreign or ambiguous devices. A subsequent worker pass treats an absent network with no owned overlay as converged rather than retrying forever.

## Security and operational constraints

- The profile remains root-owned and parsed with unknown-field rejection; key files retain the existing owner/mode/regular-file checks.
- Reconciliation continues to run with the WireGuard UDP socket in the root namespace and the interface and routes in the private router namespace.
- Preserve the established lock order: per-network writer, then identity publication lock, then read current network and identity authorization, then inspect/apply kernel state.
- Backoff affects only retry timing; it never opens forwarding or bypasses policy/lease gates.
- Logs and audit rows identify only the network, operation, outcome and revision; never include private/public keys, upstream endpoint addresses or raw profile contents.
- The helper worker is disabled for profiles without explicit `automatic_reconcile = true`.

## Acceptance

- Existing manual `vnet overlay reconcile` behavior and authorization tests remain unchanged.
- A watched profile reconciles on helper start without an operator CLI request.
- Deleting an owned interface, route or peer is repaired on the next watcher pass without changing desired revision.
- Identity revocation and active key rotation retire only the receipt-owned interface; a second watcher pass remains a no-op. Privileged integration also verifies the rotated profile key reinstalls the interface and that a foreign same-name dummy link is preserved while the profile still has the old key. Membership removal and network deletion must retire only receipt-owned interfaces and routes; ambiguous-route handling still needs privileged acceptance.
- A transient backend failure retries with bounded backoff, does not stall another configured profile, and later converges after the fault is removed.
- Restarting the helper restores configured overlays; the first pass is immediate. Privileged integration verifies startup installation for an authorized profile and periodic recreation of a deleted owned tunnel interface.
- No-op watcher passes do not add audit rows; repairs, retirements and failures are auditable and contain no secrets.
- Package and systemd acceptance verifies the existing helper lifecycle. Privileged integration verifies successful startup installation, periodic owned-link recreation, repeated failure auditing, one-time cleanup after active key rotation, foreign same-name link preservation, reinstall with the new profile key, and one-time cleanup after identity revocation; membership removal acceptance now verifies receipt-owned cleanup with ambiguous route selectors, and network deletion acceptance verifies receipt-owned cleanup with the watcher enabled. SIGTERM acceptance verifies the helper exits within ten seconds with the watcher enabled and leaves the receipt-owned WireGuard interface installed; shutdown also removes decision capture rules while preserving enforcement rules.
- The full CI matrix for the pushed PR head passes.
