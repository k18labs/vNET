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

- [x] **Step 1: Add acceptance assertions.** Check a new guest boot ID, the offline controller poll, the persisted authority watermark, absence of workload networking while offline, and recovery of the direct WireGuard route and allowed traffic only after a fresh grant. Verify reverse initiation stays denied.
- [x] **Step 2: Run the targeted guest acceptance with the original QEMU reboot setting.** Local Debian 12 IPv4 passed peering and suspend. The guest serial console printed `reboot: Restarting system`, and QEMU exited before SSH returned. The fixture exited 1 as expected with `-no-reboot` still set on guest A.
- [x] **Step 3: Allow guest-requested QEMU reboot and implement recovery sequencing.** Commit `606d6f74` enables reset for guest A and waits for a changed boot ID while its QEMU supervisor stays live. Failures retain the existing QEMU and SSH logs.
- [x] **Step 4: Run local QEMU acceptance and shell checks.** `bash -n tests/integration/qemu_remote_peering.sh`, `bash tests/integration/qemu/test_guest_distribution.sh`, and `git diff --check` passed. The full Debian 12 IPv4 fixture exited 0 with `QEMU_REBOOT_PASSED`, suspend fencing, UDP relay loss and encrypted recovery, active-flow revocation and conntrack withdrawal, and host networking cleanup.
- [x] **Step 5: Record the local kernel and acceptance evidence and commit the implementation.** [Implementation status](../../IMPLEMENTATION_STATUS.md#linux-kernel-and-distribution-evidence) records the result from QEMU 8.2.2 and Linux `6.1.0-50-amd64`. Guest A changed from `61825b9f-cd89-4b09-afaa-681b8a21b673` to `bd29c88d-98c4-43d1-b651-facfe69b520e`, while guest B kept `29590f4f-a93d-4b60-a418-555a2a2d6a0b`.
- [x] **Step 6: Push the change and verify the six GitHub Actions matrix jobs.** The push run [48942092755](https://github.com/k18labs/vNET/actions/runs/48942092755) and pull-request run [48942096352](https://github.com/k18labs/vNET/actions/runs/48942096352) completed successfully. All six Debian 12, Ubuntu 22.04, and Ubuntu 24.04 IPv4 and IPv6 jobs reported `QEMU_REBOOT_PASSED` and passed the final acceptance step.
- [x] **Step 7: Reverify suspend and reboot recovery on the expanded eight-job kernel matrix.** PR workflow [49005183913](https://github.com/k18labs/vNET/actions/runs/49005183913) completed successfully, including every standard job and all Debian 12, Debian 13, Ubuntu 22.04, and Ubuntu 24.04 IPv4/IPv6 QEMU jobs. The earlier Ubuntu 22.04 suspend timeout did not reproduce; both Jammy families completed suspend fencing, reboot recovery, and encrypted recovery.

The local run used the package built from source revision `8abc86ab4ae7d4c90d9f80ee8ef4ad86302d537c` with the updated fixture. In the privileged Docker environment, the package build and passing fixture commands were:

```bash
CARGO_TARGET_DIR=/tmp/vnet-suspend-task3-target CARGO_BUILD_JOBS=2 \
  bash packaging/deb/build.sh /var/tmp/vnet-reboot-current-package
VNET_QEMU_WORKLOAD_FAMILY=4 VNET_QEMU_GUEST_DISTRIBUTION=debian-12 \
  VNET_QEMU_GUEST_ROOTFS_CACHE=/var/tmp/vnet-qemu-peering.gIJ6wInT/bookworm-template \
  VNET_QEMU_PACKAGE=/var/tmp/vnet-reboot-current-package/vnet_0.1.0_amd64.deb \
  bash tests/integration/qemu_remote_peering.sh
```
