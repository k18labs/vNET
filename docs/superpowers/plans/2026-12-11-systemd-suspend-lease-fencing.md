# Systemd Suspend Lease Fencing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Close remote IPv4 and IPv6 lease gates before systemd sleep and keep them closed after resume until a fresh grant is applied.

**Architecture:** Add a non-claiming dataplane operation that closes only an already-owned remote router, then call it on graceful remote-agent shutdown. Add a root-owned service tied to `sleep.target` that stops and resumes the agent while preserving whether it was active, package it, and extend the existing independent-kernel QEMU acceptance to verify closed traffic while the controller is unreachable.

**Tech Stack:** Rust workspace, nftables lease gate, systemd sleep.target, Debian packaging, Ubuntu 24.04 QEMU TCG/KVM acceptance.

**Spec:** [2026-12-11-systemd-suspend-lease-fencing-design.md](../specs/2026-12-11-systemd-suspend-lease-fencing-design.md)

## Global Constraints

- `DESIGN.md` §11.2: “Controller unavailable | Keep last known valid policy for a bounded configured lease; reject new unauthorized changes”.
- `DESIGN.md` §11.2: “Missing firewall enforcement | Disable affected forwarding paths”.
- `DESIGN.md` §11.2: “Tunnel loss | Report degraded status; no plaintext fallback”.
- Remote gate closure must use the existing per-network writer lock and ownership marker.
- Shutdown closure must not create a router, claim an unowned network, or mutate a foreign-owned router.
- Systemd sleep only reopens networking through a fresh authenticated controller grant.
- Direct `/sys/power/state` and other systemd-bypassing suspend paths remain unsupported and must be documented as such.

## Review Focus

- **No remote router has been claimed yet:** shutdown is a no-op and does not claim or create one; test with a network having no remote owner marker.
- **Foreign owner or orphan router exists:** closure fails safely and cannot mutate foreign-owned state; test mismatched owner and missing marker with an existing namespace.
- **Agent was inactive before sleep:** resume does not start it; test pre/post helper state handling.
- **Controller stays unreachable after wake:** both families remain closed and no traffic passes; cover in QEMU.
- **Controller returns after wake:** traffic resumes only after a fresh grant is applied; cover in QEMU.

---

### Task 1: Add non-claiming owned-gate closure and graceful remote shutdown

**Files:**
- Modify: `crates/dataplane/src/authority.rs`
- Modify: `crates/agent/src/remote.rs`
- Test: `crates/dataplane/src/authority.rs` unit tests and `crates/agent/src/remote.rs` unit tests

**Interfaces:**
- Add `RemoteNetworkWriter::existing_for_close(network, controller, node) -> Result<Option<RemoteNetworkWriter<'_>>, DataplaneError>`; it locks the network, returns `None` only when both owner marker and router are absent, and returns a writer only for the exact durable owner.
- Add `RemoteAgent::close_gate_on_shutdown()` and call it on both shutdown exits from `run_until`.

- [x] **Step 1: Write failing tests**

Test no-claim no-op, owned gate closure for IPv4 and IPv6, foreign owner rejection, and orphan-router fail-closed behavior. Test that remote `run_until` invokes shutdown closure before returning.

- [x] **Step 2: Run focused tests and confirm failure**

Run: `cargo test --locked -p vnet-dataplane remote_close -- --nocapture && cargo test --locked -p vnet-agent remote_shutdown -- --nocapture`

- [x] **Step 3: Implement ownership-checked closure and shutdown behavior**

The no-claim closure path must not create an ownership marker or router. Preserve lock ordering by acquiring the existing `NetworkWriter` lock before reading owner state and clearing the gate.

- [x] **Step 4: Run focused tests and workspace verification**

Run: `cargo test --locked -p vnet-dataplane remote_close -- --nocapture && cargo test --locked -p vnet-agent remote_shutdown -- --nocapture && cargo test --locked --workspace`

- [x] **Step 5: Commit the dataplane and agent change**

### Task 2: Fence systemd sleep and integrate package/deployment docs

**Files:**
- Create: `deploy/systemd/vnet-suspend-guard.service`
- Create: `deploy/systemd/vnet-suspend-guard`
- Modify: `packaging/deb/build.sh`
- Modify: `packaging/deb/postinst`
- Modify: `packaging/deb/prerm`
- Modify: `packaging/deb/postrm`
- Modify: `packaging/deb/verify.sh`
- Modify: `packaging/deb/lifecycle.sh`
- Modify: `deploy/README.md`
- Modify: `docs/API.md`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

**Interfaces:**
- The helper accepts only `prepare` and `resume`; it uses a root-owned state file under `/run/vnet` to remember whether `vnet-agent.service` was active before sleep.
- The unit is an active oneshot ordered before and required by `sleep.target`; its `ExecStart` synchronously prepares sleep, while `ExecStop` resumes only a previously active agent.
- Package installation enables the suspend guard with the other vNET system units; removal and purge disable/remove its systemd state.

- [x] **Step 1: Write failing package/unit/helper checks**

Assert the built package contains the executable helper and guard unit, verifies both with `systemd-analyze verify` when available, and confirms package lifecycle enables/disables the guard.

- [x] **Step 2: Run focused packaging checks and confirm failure**

Run: `bash packaging/deb/verify.sh target/packages/vnet_*.deb`

- [x] **Step 3: Implement the sleep guard service and packaging lifecycle**

On prepare, create the protected marker before stopping the active agent; remove it and fail if stop fails. On resume, restart only when the marker exists and remove it only after a successful start. Make the guard a required `sleep.target` dependency so failed gate closure prevents normal systemd sleep.

- [x] **Step 4: Document supported systemd behavior and direct suspend limits**

Run: `systemd-analyze verify deploy/systemd/vnet-suspend-guard.service` and review deployment, API, and implementation-status text for identical limitation wording.

- [x] **Step 5: Run Debian package build, contents check, and lifecycle acceptance**

Run: `bash packaging/deb/build.sh && bash packaging/deb/verify.sh target/packages/vnet_*.deb && sudo bash packaging/deb/lifecycle.sh target/packages/vnet_*.deb`

- [x] **Step 6: Commit the systemd and packaging change**

### Task 3: Verify suspend fencing in independent-kernel QEMU acceptance

**Files:**
- Modify: `tests/integration/qemu_remote_peering.sh`
- Modify: `.github/workflows/ci.yml` only if the existing Linux networking job does not already execute the updated QEMU harness

**Interfaces:**
- Reuse the existing two Ubuntu 24.04 QEMU guests and remote controller; no new test service or topology is introduced.
- Exercise the installed `vnet-agent.service`, the packaged sleep guard, and the existing per-network gate.

- [x] **Step 1: Add a failing QEMU scenario**

With a permitted cross-network flow active, block peer A's controller management path, arm `rtcwake -m no -s 5`, and run `systemctl suspend` in peer A. After wake, assert the guard restarted the agent, the controller remains unreachable, and workload traffic is still blocked. Restore management connectivity and assert traffic recovers only after an applied fresh grant.

- [x] **Step 2: Run QEMU acceptance and observe failure before the implementation**

Run: `sudo bash tests/integration/qemu_remote_peering.sh`

- [x] **Step 3: Complete integration fixes exposed by the failing scenario**

Keep all test resources in the existing fixture cleanup path; do not use raw `rtcwake -m mem` for the supported systemd suspend acceptance.

- [x] **Step 4: Run full Linux acceptance and PR checks**

Run: `cargo fmt --all -- --check && cargo clippy --locked --workspace --all-targets -- -D warnings && cargo test --locked --workspace && sudo bash tests/integration/qemu_remote_peering.sh && gh pr checks 1 --repo k18labs/vNET`

- [x] **Step 5: Commit and push, then verify all PR checks**

Run: `gh pr checks 1 --repo k18labs/vNET`
