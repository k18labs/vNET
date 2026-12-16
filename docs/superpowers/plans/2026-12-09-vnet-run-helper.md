# Helper-Supervised `vnet run` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Enable allowlisted non-root operators to launch local `vnet run` workloads through the privileged helper, with identity/capability dropping and exact endpoint cleanup.

**Architecture:** Extend the existing versioned helper protocol with a single `RunWorkload` operation and bounded bidirectional stream frames. The helper retains the network writer until a fixed internal trampoline enters the pinned namespace, drops caller credentials/capabilities, and confirms its namespace/capability state. A supervised process relays pipe or PTY I/O, persists exact-incarnation run records, and cleans up after exit or service restart.

**Tech Stack:** Rust workspace, Unix domain sockets, Linux `setns`/PTY/pidfd/capabilities, SQLite, systemd, WSL2 privileged integration tests.

**Spec:** `docs/superpowers/specs/2026-12-09-vnet-run-helper-design.md`

## Global Constraints

- Never execute caller-controlled code while privileged; execute argv directly with no shell.
- Caller UID/GID/groups come from the authenticated Unix peer, not request data.
- Local helper work only; remote-authority workloads keep their current path.
- Preserve lock order: network writer lock, then publication lock.
- Keep namespace pinned and the writer held until namespace identity and empty capability sets are verified.
- Clean up only the endpoint incarnation created by the invocation.
- Stream chunks are at most 64 KiB; request and aggregate argv/environment payloads are bounded by the existing 1 MiB protocol frame ceiling; each argv item is at most 128 KiB, argv count at most 256, and environment at most 256 KiB.
- The helper service uses `KillMode=control-group`; `ProtectControlGroups` stays unset because its implied mount namespace breaks `/run/netns` propagation. The workload drops `CAP_SYS_ADMIN`/`CAP_DAC_OVERRIDE`, sets `no_new_privs`, and cannot write root-owned cgroup membership files. The helper receives `CAP_SYS_PTRACE` to verify cross-UID peer netns metadata and `CAP_KILL` to terminate caller-owned workloads. `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP`, `CAP_SYS_PTRACE`, and `CAP_KILL` are stripped from root-owned dataplane subprocesses and all workload processes.

## Review Focus

- Malformed, oversized, truncated, or unknown protocol frames are rejected; test protocol parser limits and frame types.
- Caller credentials or groups changing between authentication and launch are rejected; test changed UID/GID/groups and stale peer.
- Namespace or capability verification failure never releases the writer or runs argv; test altered namespace and non-empty capability sets through injectable launch checks.
- A same-name replacement endpoint and reused PID/PGID are never removed or signaled; test incarnation mismatch and stale run-record identity.
- Client/helper disconnect restores terminal state, terminates/reaps the workload, and completes exact cleanup; test pipe and PTY paths.

---

### Task 1: Typed workload protocol

**Files:**
- Modify: `crates/helper-protocol/src/lib.rs`
- Test: `crates/helper-protocol/src/lib.rs`

**Interfaces:**
- Produces `RunWorkload { network, subnet, endpoint, argv, env, cwd, interactive }` and typed frames `Started`, `StartError`, `StdinData`, `StdinEof`, `Signal`, `WindowSize`, `StdoutData`, `StderrData`, `Exit`, `SessionError`.
- Control frames encode one-byte type plus four-byte big-endian length; fixed control payloads have exact lengths; data payloads max 64 KiB.

- [x] Add failing round-trip/rejection tests for each frame, unknown frame type, truncated header/payload, invalid signal/dimensions, more than 256 argv entries, an argument over 128 KiB, environment over 256 KiB, and aggregate request over 1 MiB.
- [x] Run `cargo test -p vnet-helper-protocol` and confirm the new cases fail before implementation.
- [x] Implement bounded typed frame read/write and strict `RunWorkload` schema validation while keeping existing request framing compatible.
- [x] Run `cargo test -p vnet-helper-protocol` and confirm all cases pass.

### Task 2: Authenticated peer snapshot and run-record storage

**Files:**
- Create: `crates/helper/src/peer.rs`
- Modify: `crates/helper/src/main.rs` to register and consume `PeerIdentity`.
- Modify: `crates/controller/src/lib.rs` to persist run sessions in SQLite.
- Test: peer snapshot unit tests in `crates/helper/src/peer.rs`; run-session storage tests in `crates/controller/src/lib.rs`.

**Interfaces:**
- `PeerIdentity::capture(&UnixStream, &[u32]) -> io::Result<PeerIdentity>` reads `SO_PEERCRED`, `SO_PEERPIDFD`, `SO_PEERGROUPS`, validates the UID allowlist, and snapshots PID, UID, GID, supplementary groups, and network namespace dev/inode.
- `PeerIdentity::revalidate(&self) -> io::Result<()>` confirms pidfd liveness, host netns identity, and exact UID/GID/Groups equality against `/proc/<pid>/status` before launch.
- `RunSession { invocation_id: String, endpoint: Endpoint, child_pid: i64, child_start_time: u64, boot_id: String }`; `Store::record_run_session`, `Store::active_run_sessions`, and `Store::clear_run_session` persist the full endpoint snapshot (including its incarnation ID) in `run_sessions` before launch and clear it only after exact-incarnation cleanup.

- [x] Add failing tests for unauthorized UID, stale pidfd, changed UID/GID/groups, host namespace mismatch, run-session insert/list/clear, and simultaneous records for distinct invocation IDs.
- [x] Run focused helper tests and confirm failure.
- [x] Implement peer identity capture/revalidation and durable run-session storage using `Store` and the trusted database path.
- [x] Run focused helper tests and confirm pass; ensure recovery never signals a raw numeric PID/PGID.

### Task 3: Privilege-dropped trampoline and systemd contract

**Files:**
- Modify: `crates/helper/src/main.rs` (internal trampoline dispatch and parent supervision)
- Modify: `deploy/systemd/vnet-helper.service`
- Modify: `crates/dataplane/src/lib.rs` so helper-launched network utility commands strip the five helper-transition capabilities.
- Modify: `crates/overlay/Cargo.toml` and `crates/overlay/src/backend.rs` so helper-launched `ip`/`wg` commands share the same transition-capability scrub.
- Test: helper trampoline/capability tests, dataplane command capability tests, and systemd unit validation.

**Interfaces:**
- The internal trampoline uses only helper-created anonymous inherited pipes and the pinned namespace FD; it has no public database/path/UID/executable selection surface.
- Parent setup `pre_exec` performs only async-signal-safe FD operations.
- Trampoline enters netns, drops groups/GIDs/UID, clears ambient/bounding/effective/permitted/inheritable capabilities in documented order, sets `PR_SET_NO_NEW_PRIVS` and parent-death signal, then reports readiness and awaits the parent ACK.

- [x] Add a failing acceptance case that launches a benign command and inspects UID/GID/groups plus `CapEff`, `CapPrm`, `CapInh`, `CapBnd`, and `CapAmb` as all zero.
- [x] Run the focused privileged WSL case and confirm it fails before implementation.
- [x] Add required `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP`, `CAP_SYS_PTRACE`, and `CAP_KILL` to the helper service capability profile; set explicit `KillMode=control-group` and leave `ProtectControlGroups` unset to preserve `/run/netns` propagation. Verify startup uses `RuntimeDirectory` instead of a capability-bearing `install` command, dataplane and overlay utility subprocesses have all five transition capabilities removed while retaining network capabilities they need, and the dropped-privilege workload cannot write its root-owned `cgroup.procs`. Verify an allowlisted non-root peer succeeds through the packaged cross-UID namespace check, then verify all five capability sets are empty in the launched workload.
- [x] Implement fixed trampoline dispatch, root-parent/protocol-descriptor validation, namespace entry, ordered privilege drop, readiness handshake, and parent-side namespace/capability verification.
- [x] Run the privileged WSL case and confirm no user argv runs on any failed verification.

### Task 4: Endpoint lifecycle and workload supervision

**Files:**
- Create: `crates/helper/src/run.rs` for typed stream supervision and PTY/pipe relay.
- Modify: `crates/helper/src/main.rs` for `RunWorkload` dispatch and startup recovery.
- Modify: `crates/controller/src/lib.rs` so `RunSession` durably stores/restores the full `Endpoint` snapshot for crash recovery.
- Modify: `tests/integration/privileged_helper.sh` for end-to-end local run acceptance.
- Test: helper run supervision tests in `crates/helper/src/run.rs` and the privileged integration harness.

**Interfaces:**
- `Service::run_workload(&mut UnixStream, &PeerIdentity, RunWorkload) -> io::Result<()>` creates and reconciles the endpoint under NetworkWriter then publication lock, pins `/run/netns/<endpoint namespace>` as a `File`, calls `trampoline::prepare`, persists `RunSession` with full `Endpoint`, child PID/start time/current boot ID before `Prepared::start`, and keeps both locks through the exec ACK. It releases locks only after successful ACK; then it relays I/O, signals the child process group, and cleans the exact incarnation before clearing the run record. `run::supervise` sends `Started` only after `Prepared::start` confirms exec success; it owns typed frame relay, bounded backpressure, process-group signal handling, and child reaping on the same handler thread that created the trampoline. Start failures send `StartError`; post-start cleanup failures send `SessionError` without replacing the workload exit status. Legacy reconcile operations retain JSON response frames, while decoded RunWorkload requests use typed frames.
- Non-TTY runs use separate stdin/stdout/stderr pipes. Interactive mode is selected when CLI stdin and stdout are TTYs; use PTY, raw mode, resize relay, and guaranteed terminal restoration.

- [x] Add failing integration cases for argv boundaries, cwd/env, pipe streams, exit status, signal status, PTY input/output and resize, writer-lock ownership through exec ACK, worker-thread parent-death lifecycle, endpoint delete/recreate race, client disconnect, helper restart after child death, stale/reused PID identity, and cleanup failure.
- [x] Run focused helper integration cases and confirm failure.
- [x] Implement the supervised typed operation, keep the writer locked through verified namespace/capability ACK, then relay I/O and clean up exact incarnation on exit. Retain the handler thread as the trampoline parent until child exit.
- [x] Implement persisted run-record recovery before socket listen: systemd cgroup cleanup is relied on; confirm boot ID/start-time identity and fail closed if the exact child remains alive; reconcile/remove only the saved Endpoint incarnation. Keep the full endpoint snapshot in RunSession so cleanup remains possible after its normal tombstone has been acknowledged and deleted.
- [x] Run all focused helper integration cases and confirm pass.

### Task 5: CLI run migration and terminal behavior

**Files:**
- Modify: `crates/cli/src/main.rs`
- Modify: `crates/cli/src/helper_client.rs`
- Test: CLI helper client tests and `crates/cli/tests` local run coverage.

**Interfaces:**
- `HelperClient::run(RunWorkload) -> Result<u8, HelperClientError>` sends the initial request and relays typed stream frames.
- The client honors the 65,536-byte initial stdin credit from Started, replenishment frames, and a strict 65,536-byte outstanding window. It continues to send signals, window sizes, and EOF while stdin credit is zero.
- CLI selects local-helper operation for local authority, retains the root-only fallback only when the helper socket is unavailable, and preserves the prior direct execution path when remote authority is configured.

- [x] Add CLI tests for helper protocol selection, remote-authority bypass, stdin EOF, split output streams, signal forwarding, TTY detection, raw-mode restoration after error, and exit status.
- [x] Run focused CLI tests.
- [x] Implement client streaming and route local `vnet run` through the helper while preserving current CLI options and endpoint incarnation semantics.
- [x] Run focused CLI tests and confirm pass.

### Task 6: Recovery, package docs, and complete acceptance

**Files:**
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Modify: helper install/admin docs and systemd packaging manifests found during implementation.
- Test: `tests/integration/privileged_helper.sh` and existing CI acceptance workflows.

- [x] Add failing package acceptance checks for the exact systemd capability list, allowlisted cross-UID authentication with peer namespace validation, cgroup kill mode, protection against workload cgroup migration, helper restart cleanup, and host firewall/forwarding invariance.
- [x] Run the package/WSL acceptance checks and confirm failure.
- [x] Document install prerequisites, allowlist configuration, terminal behavior, recovery behavior, and remaining physical multi-host validation limits; update implementation status from the observed results.
- [x] Run formatting, strict Clippy, workspace unit/integration tests, Debian package verification, and full privileged WSL helper acceptance; record exact results.
- [x] - [x] Commit each task independently with focused messages, push branch `feature/manual-overlay-reconcile`, refresh draft PR #1, and verify GitHub checks.
Task 4 review ruling: a launch intent must be committed atomically with endpoint allocation before reconciliation or process preparation; process identity attaches before exec ACK. Recovery cleans no-child intents using the saved endpoint snapshot. Process liveness uses a default process pidfd (whole thread group) after validating start time to avoid treating a zombie leader as a dead group. Input backpressure must preserve bounded buffering while continuing to accept control frames.


### Task 7: Complete local dataplane drift detection

**Files:**
- Modify: crates/agent/src/lib.rs for cached-revision health gating.
- Modify: crates/dataplane/src/lib.rs for firewall/forwarding/endpoint link/address/route health inspection.
- Test: agent unit tests and Linux privileged same-revision drift integration tests.

**Acceptance:**
- Ordinary local networks reapply the same desired revision when firewall contents, forwarding sysctls, endpoint link state, endpoint address, or required routes drift.
- Drift repair uses the existing fail-closed reconcile path; missing enforcement never leaves forwarding open during repair.
- Root WSL acceptance mutates each kernel object without changing desired revision, then verifies agent repair and final health.
- Keep network writer lock held across health inspection and repair; do not broaden privilege or alter host firewall/forwarding.




### Task 8: WSL acceptance expansion

**Files:**
- Modify: `tests/integration/local_drift.sh` to cover IPv4 and IPv6 forwarding drift together.
- Modify: `docs/IMPLEMENTATION_STATUS.md` with current WSL same-kernel remote-agent/peering and local-drift acceptance results.

**Acceptance:**
- The resident agent repairs IPv6 forwarding drift at an unchanged revision and keeps both private forwarding families fail-closed during repair.
- Rerun the local drift, two-agent remote-agent, and peering WSL harnesses and record exact results and the shared-kernel limitation.
