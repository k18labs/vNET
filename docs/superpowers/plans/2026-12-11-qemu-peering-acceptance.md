# Independent-kernel QEMU peering acceptance plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Make the existing independent-kernel QEMU remote-agent lab reproducibly verify bilateral peering, policy, revocation, and recovery under WSL2 or Docker.

**Architecture:** Use a disposable QEMU/TCG fixture that boots two independent Linux guests from Ubuntu 22.04 Jammy, Ubuntu 24.04 Noble, or Debian 12 Bookworm root filesystems, connects their WireGuard underlay through a fixed-port UDP process isolated in its own network namespace, and lets each guest run the same vNET remote agent and dataplane used in production. Give each guest a separate QEMU user-mode management NIC with SSH port forwarding so controller access stays available while the underlay relay is cut. Preserve guest artifacts and logs on failure. Physical multi-host connectivity remains a separate acceptance requirement.

**Tech Stack:** Bash, QEMU x86_64 TCG, Linux guests, vnetd, vnet-agent, WireGuard, nftables, iproute2, conntrack, curl, OpenSSL.

**Spec:** `DESIGN.md` sections 4.2, 6.2, 6.4, 6.5, 11.1, 11.2 and 13.

## Global constraints

- Preserve Apache-2.0 headers and repository style.
- Do not use the host kernel namespace harness as a substitute for guest kernel acceptance.
- Assert distinct guest boot IDs and report each kernel release; the releases may match. Report that the underlay is virtual and host-relayed.
- Keep controller management reachable independently of the WireGuard relay so tunnel loss and recovery remain observable.
- Use isolated guest TAP links and a fixed-port UDP relay in a private namespace; do not bridge guest L2 networks or enable host IP forwarding as an overlay path.
- Select guests with `VNET_QEMU_GUEST_DISTRIBUTION` (`ubuntu-22.04`, `ubuntu-24.04`, or `debian-12`); report the rootfs content digest, exact guest kernel/package versions, QEMU version, vNET source revision, and binary hashes for each run. Fresh debootstrap uses the selected distribution's default mirror, configurable with `VNET_QEMU_MIRROR`; set `VNET_QEMU_ROOTFS_CACHE` to reuse a previously provisioned rootfs.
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

- `tests/integration/qemu/guest_distribution.sh`: supported guest suite, kernel package/glob, and mirror mapping.
- `tests/integration/qemu_remote_peering.sh`: host-side prerequisite checks, disposable guest-rootfs creation, isolated guest/relay setup, controller lifecycle, stage coordination, assertions, diagnostics, and cleanup.
- `tests/integration/qemu/remote_peering_guest.sh`: guest boot-time setup that reports kernel identity, configures the separate management and underlay interfaces, starts the remote agent and workload services, and responds to host-controlled phases through SSH.
- `.github/workflows/ci.yml`: optional dedicated job only after the fixture demonstrates reliable runtime within hosted runner limits.
- `docs/IMPLEMENTATION_STATUS.md`: evidence and limitations for the repeatable QEMU result.

## Tasks

1. **Prove guest boot identity and establish the management channel.** Add a host integration probe that boots two guests using selected Linux artifacts and QEMU TCG, records distinct `/proc/sys/kernel/random/boot_id` values and kernel releases, confirms each guest can reach a read-only host readiness endpoint over QEMU user networking, and tears down all owned resources. The committed BusyBox probe establishes only this boot/control prerequisite; Task 2 must add the distinct underlay interface and relay. Verify a deliberate guest boot failure preserves useful logs.
2. **Provision production-capable guests and exercise peering.** Build minimal root filesystems for the selected supported guest with its own kernel/modules, networking tools, SSH, and vNET agent binaries. Use a separate management NIC and two unbridged TAP links in an isolated relay namespace; the only connection between guest underlay links is a fixed-port UDP relay. Add controller setup for networks, endpoints, credentials, and agents. Assert one-sided approval remains pending with no route or traffic; bilateral approval installs direct routes; allowed traffic succeeds; reverse initiation and destination-side deny fail.
3. **Exercise revoke and tunnel failure.** Keep a TCP flow active during peering revoke; wait for both agent acknowledgments; verify traffic, routes, and matching conntrack state are withdrawn. Cut and restore only the UDP relay; confirm controller access stays available, assert degraded status and no plaintext path, and verify encrypted recovery.
4. **Automate, document, and review.** Run the script repeatedly under WSL2/Docker, confirm host forwarding/firewall are unchanged, record the rootfs digest and tool versions plus the physical-underlay limitation, update implementation status, and add a CI job only if hosted QEMU TCG runtime and privileges are reliable. Run shell syntax checks and the acceptance fixture, then request independent read-only review.

## Acceptance

- Two distinct guest boot IDs are observed and reported; each guest runs its own vNET agent and Linux dataplane.
- Controller access remains available with the isolated fixed-port UDP relay disabled; only configured WireGuard UDP is forwarded by the relay.
- Host IPv4/IPv6 forwarding and firewall state match their pre-run snapshots after teardown.
- Rootfs content digest and exact guest package/kernel and tool versions are reported; the underlay relay is explicitly identified as virtual. Reuse the digest-matched cached rootfs to keep guest artifacts fixed across runs.
- Bilateral approval, direct route installation, traffic allow/deny, destination-side policy, active-flow revocation, acknowledged route/conntrack withdrawal, relay loss, and recovery are asserted.
- Script is repeatable and cleanup is scoped to run-owned resources; diagnostics survive failures.
- Implementation status distinguishes this evidence from physical multi-host acceptance.

## Current status

- [x] Task 1 boot/readiness probe implemented; two distinct Ubuntu 24.04 QEMU TCG boots reported kernel release `6.8.0-155-generic`, distinct boot IDs, and reached the host readiness endpoint over QEMU user networking. A deliberately failing first run preserved serial/controller diagnostics in the fixture cleanup path.
- [x] Task 2 extends the fixture to separate Ubuntu 24.04 guest root filesystems and kernels, SSH management, vNET agents, TAP underlay, and the isolated fixed-port UDP relay. Acceptance passed locally with QEMU 8.2.2 and guest kernel `6.8.0-31-generic`: one-sided approval stayed pending without routes or workload traffic in either direction; bilateral approval installed the direct route and allowed the configured flow; reverse initiation and destination-side deny were blocked. The host forwarding/firewall snapshot matched after cleanup. Run rootfs SHA-256: `f26401e953d7b8f35077eb1e2769da6d3ef64bc77b11f32a3628cb5d3f7c13f6`; source base `f4b894d482af77857a679445559136e158028bc1` with working-tree changes; vnetd SHA-256 `8666d63c55ad0879e8595af12aab18a84883fc79591797777fdb5eb518aa73a4`, vnet-agent SHA-256 `1ead58698f7d86aa488711c56300e926d59a5912247473029fb381873639e709`.
- [x] Task 3 passed twice in Docker with separate Ubuntu 24.04 guest kernel instances on `6.8.0-31-generic`, QEMU 8.2.2 and rootfs SHA-256 `f26401e953d7b8f35077eb1e2769da6d3ef64bc77b11f32a3628cb5d3f7c13f6`; the final run boot IDs were `1247b7c4-4ebd-40f4-8d1d-6f291c3497e0` and `1c11fee6-86a9-49bd-8a90-3d6577996f5c`. Both routers held matching conntrack state for an active TCP echo flow before revocation. After both agents acknowledged the new revision, successful echoes stopped, managed routes were absent on both guests, and matching conntrack state was cleared on both routers. Stopping only the fixed-port UDP relay left SSH/controller access available, both agents reported degraded, and client/server logs recorded zero post-cut workload packets after a 500 ms in-flight settling window. Resuming the relay restored encrypted HTTP traffic. The tested source base was `e040053f57b11d01c9492131c04660c048f94105` plus working-tree fixture changes. The underlay remained virtual and host-relayed; this does not establish physical two-host acceptance.
- [x] Hosted CI feasibility decided: no hosted job was added because the fixture depends on nested QEMU TCG, network namespaces, TAP creation and a multi-minute guest handshake/recovery wait; supported runner privileges and runtime have not been established. Run it in the documented local Docker/WSL environment.
- [x] Repeatability review, documentation and independent read-only review complete. The final 500 ms settling-window assertion passed on the second full run; physical two-host acceptance remains open.
- [x] Expanded the fixture and CI matrix to Ubuntu 24.04 and Debian 12, IPv4 and IPv6. In Docker with QEMU 8.2.2, both Debian 12 IPv4 and IPv6 full acceptance runs passed on separate Linux `6.1.0-50-amd64` guests (`linux-image-amd64 6.1.176-1`, nftables `1.0.6-2+deb12u2`, iproute2 `6.1.0-3`, WireGuard tools `1.0.20210914-1+b1`). IPv4 rootfs SHA-256 `2a3257c7eb2a770bd483a0c9ae45c23c26dbcdf77ef91b6e3ac5aa6e5ee583b8`; IPv6 rootfs SHA-256 `35c0f95ca02f645df52ebd115055c0232c0f76fc92ccfe4e079fdd04589c174b`. The tests covered policy, active-flow revocation and conntrack withdrawal, relay loss with independent controller access, system suspend lease fencing, and encrypted recovery. Boot IDs: IPv4 `7ec92e31-af9a-4926-9f15-930c6ea2bf34` / `77e36315-2327-434c-9e72-83ebaf385378`; IPv6 `143baebd-f88d-46a0-a259-cb962a305aab` / `c5324d78-b61f-4f2d-8e9f-fa1ba61d6046`. The guest setup asserts that Debian 12 reports `SO_PEERPIDFD` missing with `ENOPROTOOPT` and Ubuntu 24.04 reports it available; both full IPv4 acceptance reruns passed with these assertions. Debian 12 boot IDs in the capability-check reruns were `67ef1be4-5203-4ca0-8a67-80d418610bbf` / `d870e1c0-afbb-4551-93e8-45097df1bb7a` (IPv4) and Ubuntu 24.04 `a165ae31-9bae-49c6-9d58-67371c60749d` / `f91aadd8-9796-4a6d-8a53-f8502332ef70` (IPv4). Ubuntu-built binaries emit a glibc weak-version warning for optional pidfd symbols on Debian 12; the tested agent and suspend-fence verification continued via fallback, and clean lower-glibc-native package portability remains to be evaluated. A first IPv6 attempt exposed and fixed a guest address discovery helper that only matched IPv4 formatting. The underlay is virtual and host-relayed; physical two-host acceptance remains open.
- [x] Added Ubuntu 22.04 Jammy/Linux 5.15 to the guest distribution selector and CI matrix. Local Docker QEMU IPv4 full acceptance passed with QEMU `8.2.2`; both guests ran kernel `5.15.0-25-generic`, packages `conntrack=1:1.4.6-2build2`, `curl=7.81.0-1`, `iproute2=5.15.0-1ubuntu2`, `linux-image-virtual=5.15.0.25.27`, `nftables=1.0.2-1ubuntu2`, `openssh-server=1:8.9p1-3`, and `wireguard-tools=1.0.20210914-1ubuntu2`. Rootfs SHA-256: `4a146360d558751aa7c42ceaeefc20bc04196fe5149ec2f4a74f5223c4edbbc8`. Boot IDs: `bc1ceb86-6530-41b6-8e85-22437d610004` and `8cd0eccf-570c-4e09-98ef-f7eb5f13cdff`. `vnet doctor` reported `SO_PEERPIDFD` unavailable; the workload acceptance used fallback paths. Full policy, active-flow revoke/conntrack withdrawal, relay outage with independent management, suspend fencing, and encrypted recovery passed. The container mount had no Git metadata, so the runner could not report a source revision; the test was run against the current worktree. Ubuntu-built test binaries warn about optional pidfd symbol versions on Jammy glibc 2.35. IPv6 CI acceptance is still pending. The underlay remains virtual and host-relayed, not physical-host evidence.
