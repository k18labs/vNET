# QEMU Agent Reboot Recovery Acceptance Design

**Status:** Approved under the active vNET build goal
**Date:** 2026-12-12

## Intent

Prove that a remote agent guest recovers safely after a complete Linux reboot. The test addresses DESIGN.md's requirement that an agent restart reconciles persisted state without enabling unfiltered forwarding.

## Approaches

1. Extend the existing two-guest QEMU peering fixture to reboot guest A while the controller URL in its enabled agent service points to an unreachable address. Verify the new boot has no workload namespace or tunnel, restore its original service environment, and require fresh authority, expected traffic, and denied reverse initiation. **Selected:** this exercises the real package, systemd boot, persistent disk, independent guest kernel, controller grant, and overlay in the existing acceptance environment.
2. Test only an agent process restart in the existing guest. This does not exercise kernel-state loss or system startup and already has coverage.
3. Add a separate reboot fixture. This duplicates existing guest boot and networking setup without adding a distinct condition.

## Design

Use the current independent-kernel QEMU peering test and its persistent guest disks. Permit a guest-requested reboot to reset the virtual machine while keeping the QEMU process alive. Before reboot, replace guest A's agent environment with an unreachable controller address and request a system reboot. Wait for SSH to return with a different boot ID. Confirm the agent service is active but no workload namespace, endpoint address, or WireGuard tunnel exists while fresh authority is unavailable. Restore the original agent environment and restart the service. Wait for its current revision and fresh grant, then verify the allowed A-to-B flow works, reverse initiation remains denied, and the direct WireGuard route is present.

## Constraints and non-goals

- Keep the acceptance in the existing QEMU CI matrix and preserve its cleanup/diagnostic behavior.
- Use boot IDs to prove a full kernel reboot occurred.
- Do not claim physical-host or real-underlay coverage.
- Do not change product networking behavior; this adds acceptance coverage only.
- Keep the agent automatically enabled across reboot; only its controller URL is changed for the fail-closed interval.
