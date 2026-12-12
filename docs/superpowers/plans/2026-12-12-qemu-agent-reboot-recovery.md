# QEMU Agent Reboot Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Verify remote-agent recovery and fail-closed behavior across a complete QEMU guest reboot.

**Architecture:** Extend the existing two-guest peering acceptance. Reboot guest A with the agent enabled but unable to contact the controller, verify clean kernel networking state after the boot ID changes, then restore its controller URL and require a fresh grant before traffic returns.

**Tech Stack:** Bash, QEMU, SSH, systemd, Linux networking tools.

**Spec:** [2026-12-12-qemu-agent-reboot-recovery-design.md](../specs/2026-12-12-qemu-agent-reboot-recovery-design.md)

## Global Constraints

- The design requires that an agent restart reconcile persisted state and never enable unfiltered forwarding.
- Physical two-host acceptance remains unclaimed.
- The existing QEMU fixture's cleanup and diagnostics must remain intact.
- The agent service remains enabled through the guest reboot.

## Review Focus

- Guest reboot must reset the guest kernel without exiting QEMU; verify the boot ID changes while the QEMU supervisor remains alive.
- Controller-unavailable boot must have no endpoint namespace/address or WireGuard tunnel before fresh authority is restored.
- Fresh controller authority must restore the intended route and allowed flow while reverse initiation remains denied.
- SSH polling must distinguish the expected reboot disconnect from QEMU process failure and boot timeout.
- Existing suspend, tunnel-loss, policy, and cleanup acceptance must continue to run.

### Task 1: Reboot and recover a remote-agent guest

**Files:**
- Modify: `tests/integration/qemu_remote_peering.sh`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

**Interfaces:**
- Consume the existing guest SSH helper, `wait_peer_applied`, `peer_status`, endpoint namespace lookup, workload addresses, and peering policy state.
- Add a reboot wait helper that takes guest name, SSH port, and old boot ID, and succeeds only after SSH returns with a different boot ID while the QEMU supervisor remains live.

- [ ] **Step 1: Add acceptance assertions** for a rebooted guest with an unavailable controller, absent endpoint namespace and WireGuard tunnel, fresh-grant recovery, restored direct route, allowed forward traffic, and denied reverse traffic.
- [ ] **Step 2: Run the targeted guest acceptance** and confirm it fails because the QEMU guest currently exits on reboot or recovery behavior is not yet exercised.
- [ ] **Step 3: Allow guest-requested QEMU reboot and implement reboot/recovery sequencing** while preserving SSH/QEMU failure diagnostics.
- [ ] **Step 4: Run QEMU workflow acceptance and existing shell syntax checks.** Expected: all distro/family peering and suspend jobs pass; the rebooted guest reports a new boot ID and only recovers traffic after fresh authority.
- [ ] **Step 5: Record kernel and acceptance evidence in implementation status, then commit and push the verified change.**
