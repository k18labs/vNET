# Independent-kernel QEMU peering acceptance plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Make the existing independent-kernel QEMU remote-agent lab reproducibly verify bilateral peering, policy, revocation, and recovery under WSL2 or Docker.

**Architecture:** Add a disposable QEMU/TCG fixture that boots two independently running Ubuntu 24.04 guest kernels with minimal Noble root filesystems, connects their WireGuard underlay through a fixed-port UDP process isolated in its own network namespace, and lets each guest run the same vNET remote agent and dataplane used in production. Give each guest a separate QEMU user-mode management NIC with SSH port forwarding so controller access stays available while the underlay relay is cut. Preserve guest artifacts and logs on failure. Physical multi-host connectivity remains a separate acceptance requirement.

**Tech Stack:** Bash, QEMU x86_64 TCG, Linux guests, vnetd, vnet-agent, WireGuard, nftables, iproute2, conntrack, curl, OpenSSL.

**Spec:** `DESIGN.md` sections 4.2, 6.2, 6.4, 6.5, 11.1, 11.2 and 13.

## Global constraints

- Preserve Apache-2.0 headers and repository style.
- Do not use the host kernel namespace harness as a substitute for guest kernel acceptance.
- Assert distinct guest boot IDs and report each kernel release; the releases may match. Report that the underlay is virtual and host-relayed.
- Keep controller management reachable independently of the WireGuard relay so tunnel loss and recovery remain observable.
- Use isolated guest TAP links and a fixed-port UDP relay in a private namespace; do not bridge guest L2 networks or enable host IP forwarding as an overlay path.
- Pin the guest distribution to Ubuntu 24.04 Noble; record the exact guest kernel release, package versions, QEMU version, and vNET binary revision used for each run.
- Do not claim physical-host acceptance from this fixture.
- Keep test-created state under a unique temporary directory and clean up only resources owned by this run.
- Test-first: each new guest/control interface must have a failing acceptance assertion before its implementation is added.

## Review focus

- The two agents must use separate guest kernel boot instances and separate network/dataplane namespaces; matching kernel release strings are acceptable.
- The relay must forward only configured WireGuard UDP ports, must not route guest L3 traffic, and must be isolated from the controller management path.
- Host IPv4/IPv6 forwarding and firewall state must be unchanged after cleanup.
- Pending one-sided approval installs no route; bilateral approval installs only direct routes.
- Directional and destination-side policy are checked with actual workload packets.
- Revocation while an established flow exists removes route and conntrack state after both agent acknowledgments.
- Tunnel interruption produces degraded status and stops overlay traffic; recovery restores it without plaintext fallback.
- Cleanup and failure diagnostics never delete pre-existing host networking state.

## Files and responsibilities

- `tests/integration/qemu_remote_peering.sh`: host-side prerequisite checks, disposable Ubuntu guest-rootfs creation, isolated guest/relay setup, controller lifecycle, stage coordination, assertions, diagnostics, and cleanup.
- `tests/integration/qemu/remote_peering_guest.sh`: guest boot-time setup that reports kernel identity, configures the separate management and underlay interfaces, starts the remote agent and workload services, and responds to host-controlled phases through SSH.
- `.github/workflows/ci.yml`: optional dedicated job only after the fixture demonstrates reliable runtime within hosted runner limits.
- `docs/IMPLEMENTATION_STATUS.md`: evidence and limitations for the repeatable QEMU result.

## Tasks

1. **Prove guest boot identity and establish the management channel.** Add a host integration probe that boots two guests using selected Linux artifacts and QEMU TCG, records distinct `/proc/sys/kernel/random/boot_id` values and kernel releases, confirms each guest can reach a read-only host readiness endpoint over QEMU user networking, and tears down all owned resources. The committed BusyBox probe establishes only this boot/control prerequisite; Task 2 must add the distinct underlay interface and relay. Verify a deliberate guest boot failure preserves useful logs.
2. **Provision production-capable guests and exercise peering.** Build two minimal Ubuntu 24.04 root filesystems with matching guest kernel/modules, networking tools, SSH, and vNET agent binaries. Use a separate management NIC and two unbridged TAP links in an isolated relay namespace; the only connection between guest underlay links is a fixed-port UDP relay. Add controller setup for networks, endpoints, credentials, and agents. Assert one-sided approval remains pending with no route or traffic; bilateral approval installs direct routes; allowed traffic succeeds; reverse initiation and destination-side deny fail.
3. **Exercise revoke and tunnel failure.** Keep a TCP flow active during peering revoke; wait for both agent acknowledgments; verify traffic, routes, and matching conntrack state are withdrawn. Cut and restore only the UDP relay; confirm controller access stays available, assert degraded status and no plaintext path, and verify encrypted recovery.
4. **Automate, document, and review.** Run the script repeatedly under WSL2/Docker, confirm host forwarding/firewall are unchanged, record pinned guest artifact and tool versions plus the physical-underlay limitation, update implementation status, and add a CI job only if hosted QEMU TCG runtime and privileges are reliable. Run shell syntax checks and the acceptance fixture, then request independent read-only review.

## Acceptance

- Two distinct guest boot IDs are observed and reported; each guest runs its own vNET agent and Linux dataplane.
- Controller access remains available with the isolated fixed-port UDP relay disabled; only configured WireGuard UDP is forwarded by the relay.
- Host IPv4/IPv6 forwarding and firewall state match their pre-run snapshots after teardown.
- Pinned guest artifacts and tool versions are reported; the underlay relay is explicitly identified as virtual.
- Bilateral approval, direct route installation, traffic allow/deny, destination-side policy, active-flow revocation, acknowledged route/conntrack withdrawal, relay loss, and recovery are asserted.
- Script is repeatable and cleanup is scoped to run-owned resources; diagnostics survive failures.
- Implementation status distinguishes this evidence from physical multi-host acceptance.

## Current status

- [x] Task 1 boot/readiness probe implemented; two distinct Ubuntu 24.04 QEMU TCG boots reported kernel release `6.8.0-155-generic`, distinct boot IDs, and reached the host readiness endpoint over QEMU user networking. A deliberately failing first run preserved serial/controller diagnostics in the fixture cleanup path.
- [ ] The minimal probe has not yet been extended to full guest root filesystems, SSH, vNET agents, TAP underlay, or the isolated fixed-port UDP relay.
- [ ] Independent-kernel peering lifecycle acceptance passes locally.
- [ ] Hosted CI feasibility decided and documented.
- [ ] Documentation and independent review complete.
