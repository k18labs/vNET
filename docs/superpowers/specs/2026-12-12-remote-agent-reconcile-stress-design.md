# Remote Agent Reconcile Stress Acceptance Design

**Status:** Implemented and verified by the Linux two-agent fixture and hosted CI  
**Date:** 2026-12-12

## Intent

Add bounded concurrency acceptance for Linux remote-agent reconciliation. Existing coverage proves selected crash windows, restart behavior, lease expiry, policy withdrawal, and endpoint replacement individually. This test should catch ordering defects when desired revisions, agent restarts, and traffic checks overlap.

## Approaches

1. **Extend `tests/integration/remote_agents.sh`.** Add deterministic barriers and a bounded policy/reconcile/restart loop to the established two-agent fixture. This reuses its controller, network namespaces, WireGuard path, and traffic probes while keeping setup and cleanup in one place. **Recommended:** it tests the real CLI/controller/agent/dataplane path with the smallest new harness.
2. Add a standalone stress fixture. This provides isolation and independent timing, but duplicates certificates, namespaces, controller setup, and cleanup.
3. Add the stress scenario to each QEMU guest job. This expands kernel coverage, but multiplies runtime and tests timing-sensitive concurrency in a slow virtualized environment; the deterministic kernel behavior already has separate QEMU coverage.

## Goals

- Repeatedly change a network between allowed and denied policy revisions while both agents reconcile.
- Restart one agent during the bounded revision sequence and prove it resumes from persisted authority without enabling a stale or unauthorized flow.
- After each acknowledged deny revision, verify workload traffic is denied; after an allow revision, verify only the intended direction succeeds.
- Confirm both agents converge to the final revision and final dataplane policy before cleanup.
- Keep iterations, deadlines, and wait loops bounded; retain useful logs on failure.

## Non-goals and constraints

- Do not change production policy, lease, or reconciliation behavior as part of this acceptance task.
- Do not claim physical multi-host or broader kernel coverage from the shared-kernel harness.
- Do not replace existing SIGKILL/lease-expiry, endpoint replacement, QEMU reboot, or kernel matrix tests.
- Avoid probabilistic sleeps as synchronization; use revision/status barriers and traffic assertions.

## Proposed implementation

Extend `tests/integration/remote_agents.sh` and its existing Linux CI step. Use a fixed, small number of iterations with alternating deny/allow revisions. Restart agent B once at a controlled point while a deny revision is current, wait for both agents to acknowledge the exact final revision, and assert denied traffic during the deny phase and authorized directional traffic after the final allow. A separate failure-injection loop is out of scope for this first acceptance addition.

## Acceptance

- The stress scenario completes within a fixed timeout and cleans all test processes, namespaces, firewall rules, and temporary files.
- Every completed deny revision has no subsequent successful probe after both acknowledgments.
- Agent restart cannot restore traffic from an older accepted revision; recovery requires the current controller revision.
- The final applied revision and kernel policy match the final desired state on both agents.
- Existing Linux integration and QEMU kernel acceptance remain green.
