# Remote Agent Reconcile Stress Acceptance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add bounded same-kernel stress acceptance for concurrent remote-agent reconciliation, policy changes, and one agent restart.

**Architecture:** Extend the existing two-agent Linux integration fixture, which already runs independent agent processes against a shared controller and isolated router/workload views. Add exact-revision barriers so the test checks traffic only after both agents report the target revision, then alternate deny/allow policy and restart agent B once while deny is active.

**Tech Stack:** Bash, curl, Python 3, Linux network namespaces, WireGuard, nftables, vnetd, vnet-agent.

**Spec:** [2026-12-12-remote-agent-reconcile-stress-design.md](../specs/2026-12-12-remote-agent-reconcile-stress-design.md)

## Global Constraints

- Do not change production policy, lease, or reconciliation behavior as part of this acceptance task.
- Do not claim physical multi-host or broader kernel coverage from the shared-kernel harness.
- Do not replace existing SIGKILL/lease-expiry, endpoint replacement, QEMU reboot, or kernel matrix tests.
- Avoid probabilistic sleeps as synchronization; use revision/status barriers and traffic assertions.

## Review Focus

- A status report from an older revision must not satisfy a wait for the expected revision; compare `desiredRevision` and `lastReport.appliedRevision` exactly.
- Agent B restart must not restore a stale allow policy while the controller's current revision denies traffic.
- A deny check must occur after both node acknowledgments, then fail workload HTTP probes in both directions.
- An allow check must restore only the configured direction; reverse initiation remains denied.
- Repeated API updates and restarts must remain bounded and allow the existing cleanup trap to remove every process and network object.

---

### Task 1: Add exact-revision barriers and policy/restart stress acceptance

**Files:**
- Modify: `tests/integration/remote_agents.sh`

**Interfaces:**
- Consume: existing `status_json`, `wait_applied`, `start_agent`, `admin`, `net`, `rev`, endpoint IDs/addresses, workload namespaces, and `agent_b` PID variable.
- Produce: `wait_revision <expected_revision_a> <expected_revision_b>` that returns only after each node reports recent, non-pending, `applied` status with its own exact `appliedRevision == desiredRevision` target.
- Produce: bounded policy update helper that captures both nodes' current desired revisions, publishes one endpoint-scoped TCP/18080 deny or allow update using the current network ETag, then waits for publication to settle and both node-specific desired revisions to advance. The ETag guards the network mutation; it is not an agent snapshot revision.

- [x] **Step 1: Add per-node revision barriers that reject stale status.** Before each update, capture each node's desired revision. Publish one update at a time, then wait until both nodes have `publicationPending=false` and strictly advanced desired revisions; those distinct values become the update's targets. Add `wait_revision` to require recent, non-pending, applied status with each node's exact desired/applied revision pair equal to its target. Use bounded polling (100 polls at 200 ms) and include both reports on failure.
- [x] **Step 2: Add a bounded alternating policy scenario.** Start an HTTP listener on endpoint A as well as the existing listener on B. Publish six endpoint-scoped revisions (deny, allow, repeated three times), await both agents at each exact revision, verify denied traffic in both directions after deny, and verify A-to-B HTTP succeeds while B-to-A fails after allow.
- [x] **Step 3: Restart agent B during a deny revision.** After both agents acknowledge the third (deny) revision and traffic is denied, SIGKILL B, wait for its process to exit, restart it with the existing `start_agent` configuration, wait for the same exact revision, and verify the deny remains enforced before publishing the next revision.
- [x] **Step 4: Run shell syntax and the targeted Linux integration.** Run `bash -n tests/integration/remote_agents.sh`, then execute the fixture in the privileged Debian 13 Docker environment with the built `vnetd` and `vnet-agent`; require its existing pass marker and cleanup checks.
- [x] **Step 5: Commit the independently reviewable fixture change.** Commit only `tests/integration/remote_agents.sh` with a message describing bounded remote-agent reconciliation stress acceptance.

### Task 2: Record and publish acceptance evidence

**Files:**
- Modify: `docs/IMPLEMENTATION_STATUS.md`

- [x] **Step 1: Update the stress-coverage status after Task 1 passes.** Replace the statement that stress testing remains open with a scoped statement that the Linux two-agent fixture runs six exact-revision deny/allow transitions and a restart-under-deny case; retain physical-host and broader distribution stress as open.
- [x] **Step 2: Verify and publish.** Run `git diff --check`, push the implementation and status update to `feature/manual-overlay-reconcile`, and verify the latest PR checks, including `linux-network`, complete successfully. Both push and pull-request CI runs for `1f556b525998c06931eca9671d7028f1b0ec2023` passed, including all eight QEMU jobs and `linux-network`.
