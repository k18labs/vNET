# Systemd Suspend Lease Fencing Design

**Status:** Implemented and verified by independent-kernel QEMU suspend and recovery acceptance.
**Date:** 2026-12-11

## Problem

Remote grants are measured by Linux `CLOCK_BOOTTIME`, but the nftables gate currently uses a relative kernel timeout that pauses during deep system suspend. QEMU testing observed the gate remain open after the controller grant expired during suspend. This violates the bounded outage behavior in `DESIGN.md` for hosts that enter system sleep through systemd.

## Decision

Use a root-owned systemd oneshot service pulled in by `sleep.target`. Before sleep, it records whether `vnet-agent.service` is active and synchronously stops it. The remote agent's graceful shutdown closes the gate for both IPv4 and IPv6 under the existing network writer lock. If stopping the agent or closing the gate fails, the sleep guard fails and does not authorize suspend. When `sleep.target` is stopped after resume, the guard restarts the agent only if it was active before sleep. The gate remains closed until a fresh challenge-bound controller grant is accepted and applied.

Closing on agent shutdown must not create or claim a router. It may close only an existing router whose durable owner marker matches the configured controller and node. A missing marker with an existing router is an error and must fail closed; an absent router with no marker is a no-op.

Package the service and its root-owned helper in the Debian package, include manual systemd installation guidance, and exercise the real suspend/resume path in the Ubuntu QEMU acceptance fixture. During the QEMU suspend case, block the guest's controller connection so it cannot immediately renew; verify cross-network workload traffic remains blocked after resume, then restore management connectivity and verify encrypted traffic recovers after a new grant.

## Limits

The fence applies to systemd sleep paths that activate `sleep.target`. Direct raw writes to `/sys/power/state`, `rtcwake -m mem`, or another path that bypasses systemd can bypass the pre-sleep fence. Such paths remain unsupported; this change does not claim a kernel-enforced wall-clock timeout during arbitrary suspend.

The change does not extend the grant or restore a prior lease after restart. The normal challenge, staging, policy verification, and gate-arm path remains the only way to reopen forwarding.

## Acceptance

- Stopping a remote agent closes its existing owned dual-stack grant gate before the process exits.
- Graceful shutdown with no remote-owned router neither creates a router nor claims a local network.
- A foreign or ambiguous router owner prevents closure from mutating it and causes the sleep preparation to fail.
- `sleep.target` waits for the remote agent's gate closure and restarts the agent after wake only if it was active before sleep.
- A fresh remote grant is required to reopen the gate after resume.
- QEMU Ubuntu acceptance uses real `systemctl suspend` with an RTC wake alarm, blocks controller communication during sleep, checks post-resume traffic stays closed, and verifies recovery after connectivity returns.
- Documentation clearly distinguishes systemd sleep coverage from direct raw suspend bypass.
