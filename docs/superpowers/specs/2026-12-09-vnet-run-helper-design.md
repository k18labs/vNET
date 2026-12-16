# Helper-Supervised `vnet run` Design

**Status:** Implemented and verified in privileged Linux acceptance and CI.

## Intent

Allow an authorized, unprivileged operator to use `vnet run` without granting the CLI process Linux network-administration capabilities. The root-owned local helper owns endpoint lifecycle and namespace entry, then runs the requested workload as the authenticated caller with no retained capabilities. This completes the local workload path under the design's narrow privileged networking boundary.

## Current behavior

The CLI currently opens the controller database, acquires `NetworkWriter`, creates and reconciles an endpoint, and calls `NetworkWriter::run`. The dataplane pins the endpoint namespace, launches `ip netns exec ... setpriv`, verifies the child's namespace inode before releasing the writer, then the CLI forwards signals, waits for status, and removes the exact endpoint incarnation.

Returning a namespace FD from the helper is insufficient: Linux still requires `CAP_SYS_ADMIN` to enter a network namespace. A separate helper-owned process also cannot join the CLI's terminal session, so interactive workloads need a PTY relay to preserve terminal behavior.

## Goals

- Let an allowlisted non-root operator run a local workload without running the CLI as root.
- Keep command parsing, presentation, and client control in the CLI; the helper performs only validated endpoint/network operations and the privileged namespace transition.
- Execute argv directly, without a shell, only after dropping to the authenticated caller's UID, GID, supplementary groups, and Linux capabilities and setting `no_new_privs`.
- Preserve namespace pinning, writer-lock handshake, endpoint-incarnation cleanup, exit status, signal delivery, working directory, environment, standard streams, and interactive terminal behavior.
- Keep remote-authority networks outside the local helper path.
- Fail closed if state changes, authorization fails, namespace verification fails, or privilege dropping fails.

## Non-goals

- Do not create a general root command runner or accept executable paths for execution as root.
- Do not add container or VM adapters in this slice.
- Do not change the CLI's documented behavior for remote-authority workloads.
- Do not claim process or filesystem isolation beyond the existing namespace and capability behavior.

## Approaches considered

1. **Keep `vnet run` root-only.** This preserves the existing behavior and the helper's current no-workload-launch boundary, but does not complete the ordinary-operator privilege-separation goal.
2. **Pass a namespace FD to the CLI.** This avoids a helper command API but does not work for an ordinary user because `setns` still requires `CAP_SYS_ADMIN`; it also fails to retain the existing writer-lock handoff. Rejected.
3. **Have the authorized helper supervise a child and drop privileges before exec.** This keeps endpoint validation, the network writer, and the namespace-entry handshake in one trusted component. The helper accepts a typed launch request, enters the pinned namespace in a child, drops to credentials derived from the authenticated Unix peer, then calls `execve` directly. The helper reports process completion to the CLI. This is the selected approach because it meets the privilege boundary while preserving the existing lifecycle contract.

## Protocol and authorization

Add a versioned `RunWorkload` operation scoped to the requested network, subnet, endpoint name, argv, environment, and working directory. Do not accept a database path, namespace path, UID/GID, capabilities, shell string, or arbitrary helper executable. The helper obtains UID/GID from `SO_PEERCRED` and supplementary groups from `SO_PEERGROUPS`, validates the live peer through its pidfd, then re-reads `/proc/<pid>/status` before launch and rejects any UID/GID/group change from the authenticated snapshot. It also confirms the peer remains in the helper's host network namespace.

Bound argv count, individual argument size, total argv/environment bytes, initial frame size, and stream chunk sizes. After the initial JSON request, use typed binary frames on the same Unix stream: `Started`, `StartError`, `StdinData`, `StdinEof`, `Signal`, `WindowSize`, `StdoutData`, `StderrData`, `Exit`, and `SessionError`. Each binary frame has a one-byte type, a four-byte big-endian length, and a bounded payload; control frames have exact fixed lengths. Reject unknown frame types, truncated frames, invalid signal values, and invalid terminal dimensions. This avoids `SCM_RIGHTS` descriptor/frame association ambiguity. The child receives the working directory and environment in the initial request but accesses them only after credentials have been dropped.

For non-interactive runs, the helper pipes child stdin/stdout/stderr and multiplexes those streams over the control connection. The client sends stdin data and EOF frames and relays stdout/stderr to its own descriptors. For interactive runs, the helper creates a PTY, starts the child in a new session with the PTY slave as its controlling terminal, and relays PTY bytes and window-size changes over the same stream. The CLI temporarily enters raw terminal mode and restores the original mode on all exit and error paths. Terminal Ctrl-C is sent through the PTY; other registered signals use typed `Signal` control frames. The client does not receive or signal a raw child PID.

The helper must not execute user-controlled code until after it has entered the pinned endpoint namespace and dropped all capabilities, ambient capabilities, and bounding-set privileges; it must set `PR_SET_NO_NEW_PRIVS`, close privileged descriptors, set the authenticated user's supplementary groups and real/effective/saved GID and UID, and execute argv directly. To avoid running Rust code in a post-fork child of the multithreaded service, the service starts a fixed internal trampoline mode of the root-owned helper binary. It passes the pinned namespace FD and bounded launch payload over anonymous inherited pipes; the trampoline accepts no payload path or descriptor number from command-line input and requires private protocol descriptors created by the root helper. The helper validates that the trampoline parent is the root-owned helper executable before sending any payload. The `pre_exec` closure performs only async-signal-safe descriptor operations. The trampoline runs in a fresh process image, enters the namespace, drops credentials and capabilities, sends a readiness message, and waits for the service's one-byte continue acknowledgment. The service verifies the child's namespace inode and capability sets before acknowledging; only then does the trampoline call `execve` on argv with no shell.

Dropping the bounding set requires `CAP_SETPCAP`, so the helper's systemd capability set must include only the additional `CAP_SETUID`, `CAP_SETGID`, and `CAP_SETPCAP` needed for this transition, and `CAP_SYS_PTRACE` to verify the authenticated peer's `/proc/<pid>/ns/net` identity across UIDs, and `CAP_KILL` so the supervisor can terminate workloads after they drop to another UID, alongside its existing network capabilities. These capabilities expand the helper's authority, so keep `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP`, `CAP_SYS_PTRACE`, and `CAP_KILL` in the trusted helper and internal trampoline only. All root-owned dataplane and overlay utility subprocesses must drop these transition capabilities from their bounding, effective, permitted, inheritable, and ambient sets before exec; workloads must also verify empty sets. In the trampoline, clear ambient capabilities; drop every bounding-set bit while `CAP_SETPCAP` is effective; set supplementary groups and real/effective/saved GID and UID from the authenticated snapshot; clear effective/permitted/inheritable capabilities; set `PR_SET_NO_NEW_PRIVS`; close every descriptor except the pinned namespace and private handshake channel; then wait for the continue acknowledgment. The systemd unit explicitly uses `KillMode=control-group` and leaves `ProtectControlGroups` unset: systemd implies API filesystem mount namespacing for that directive, changing `/run/netns` mount propagation and breaking host-visible named namespaces. The workload drops `CAP_SYS_ADMIN` and `CAP_DAC_OVERRIDE`, sets `no_new_privs`, and cannot write root-owned cgroup membership files; acceptance verifies that write is denied. Acceptance inspects effective, permitted, inheritable, bounding, and ambient capability sets in the launched process.

## State and lock lifecycle

For local networks, the helper acquires `NetworkWriter` before the shared publication lock, re-reads and validates the current desired network, creates the endpoint, reconciles it, and pins the resulting namespace inode. It starts a child that enters the pinned namespace and drops credentials. Before reporting the launch as started, the helper verifies the child network namespace inode matches the pinned endpoint namespace. The helper releases `NetworkWriter` only after that check, matching current race semantics.

Before launch, the helper stores an active run record containing a random invocation ID, endpoint incarnation ID, child PID, child start time, and Linux boot ID. The child PID remains private to the helper. When the child exits, the helper reacquires the network writer and publication lock, removes only the exact endpoint incarnation created for this invocation, reconciles the removal, and clears the run record. A same-name replacement must never be removed by delayed workload cleanup. Endpoint deletion during the workload retains the current behavior: it may remove desired access while the workload's process continues in its already-pinned namespace; cleanup then becomes an idempotent no-op for that incarnation.

Each active run record contains invocation ID, endpoint incarnation, child PID, child start time, and Linux boot ID. The packaged systemd unit uses `Delegate=yes` and `KillMode=control-group`; the helper creates a private cgroup v2 child per run and moves the blocked trampoline there before exec acknowledgment. Normal leader exit and client disconnect kill all remaining cgroup members and wait for `cgroup.events` to report `populated 0` before endpoint cleanup. The kernel `cgroup.kill` interface is required (Linux 5.14 or newer); helper-mediated local run fails before user code executes when usable delegation or this interface is unavailable. Service stop/restart kills the whole helper cgroup tree before the replacement helper starts. `ProtectControlGroups` remains unset because its implied mount namespace breaks `/run/netns` propagation; the trampoline drops `CAP_SYS_ADMIN` and `CAP_DAC_OVERRIDE` before exec and acceptance confirms the workload cannot write root-owned cgroup membership files. On startup, before listening, recovery checks the recorded boot ID and process start time. If that exact child is somehow still alive, startup fails closed and leaves the record for operator recovery; it never signals a process group by a reusable numeric PGID. Once the recorded child is confirmed absent, recovery requests removal of the exact endpoint incarnation and reconciles it, clearing the record only after cleanup is acknowledged. The trampoline sets a parent-death signal before waiting for the service acknowledgment as an additional safeguard if the helper exits before systemd completes cgroup cleanup.

## Process and terminal behavior

The helper supervises one process group per invocation for interactive signal behavior and retains `CAP_KILL` only in its trusted parent supervisor so it can signal the caller-owned child. The cgroup is the complete lifecycle boundary, including descendants that change sessions or process groups. Ordinary dataplane and overlay subprocesses drop all five helper-transition capabilities before exec. After namespace, capability, and cgroup verification, it sends `Started`; the CLI then releases its initial request resources and relays input/control frames. The helper forwards `SIGINT`, `SIGTERM`, `SIGHUP`, and `SIGQUIT` to the workload process group and returns the workload's exit code or `128 + signal` in an `Exit` frame. A disconnected client causes `SIGTERM`, a bounded grace period, then `SIGKILL` to the process group, followed by cgroup-wide kill and emptiness confirmation before endpoint cleanup. The helper reaps every child. If the workload executable cannot be started after the continue acknowledgment, the trampoline reports a structured `StartError` before the service accepts workload output; no user-controlled code runs as root.

Interactive mode is selected when both CLI stdin and stdout are terminals; stderr may be redirected. In that mode the helper uses a PTY because the helper service and CLI belong to different sessions. The child creates a session, makes the PTY slave its controlling terminal, and uses the correct foreground process group; terminal output is relayed to CLI stdout. The CLI temporarily enters raw mode, relays bytes, propagates window-size changes, restores terminal settings on all exit/error paths, and reports the helper's exit status. Otherwise the helper uses separate pipes for stdin, stdout, and stderr without allocating a PTY.

## Failure handling

- Invalid or remote-owned desired state is rejected before endpoint creation.
- Reconcile failure rolls back only the newly created endpoint incarnation; cleanup failure leaves its tombstone for later reconciliation.
- Namespace-entry, identity-drop, or handshake failure kills and reaps the child and attempts exact-incarnation cleanup before reporting failure.
- Helper or client disconnect kills the supervised process group; helper restart recovers exact-incarnation run records and must not mistake an unrelated same-name endpoint or reused PID for this invocation's endpoint.
- A child exit followed by cleanup failure preserves endpoint-removal intent and reports failure without masking the workload exit status.
- If a workload exits by signal, return the conventional `128 + signal` status.

## Acceptance

- An allowlisted non-root caller can run a command in a local endpoint namespace; the workload UID/GID/groups match the caller and capability inspection shows no effective, permitted, inheritable, ambient, or bounding capabilities.
- A malicious or malformed request cannot select a caller identity, database, namespace, socket, executable for root execution, shell string, or arbitrary helper operation.
- The helper authenticates the Unix peer and rejects expired peers, unauthorized UIDs, and peers outside the host network namespace; the packaged cross-UID path is verified with its `CAP_SYS_PTRACE` service capability.
- A blocked launch cannot race endpoint deletion/recreation into entering a different namespace; the writer remains held until the pinned-inode handshake succeeds.
- Exit code, signal termination, argument boundaries, working directory, environment, non-interactive stdin/stdout/stderr, interactive PTY input/output, resize, and terminal restoration are verified.
- Normal exit, failed launch, helper disconnect, client disconnect, and cleanup failure preserve exact-incarnation cleanup semantics.
- Existing root-run CLI behavior remains supported, and remote-authority networks remain on their current authority path.
- Privileged WSL and CI acceptance verifies host forwarding/firewall state remains unchanged.

## Builder decisions

- The helper is a process supervisor for this single typed operation, not a general `exec` service. `CAP_KILL` remains in the trusted helper only for lifecycle enforcement; helper-launched dataplane utilities drop all five transition capabilities before exec, and every workload verifies with zero effective, permitted, inheritable, ambient, and bounding capabilities.
- Caller credentials are derived from the authenticated Unix peer; they are never caller-selected request fields.
- A PTY relay is required for interactive behavior because the helper cannot join the CLI's terminal session.
- The launch trampoline is a fixed internal mode of the same root-owned helper binary; it accepts only a private inherited payload and is not an additional setuid executable.
- The user requested a complete implementation against `DESIGN.md`; this design therefore treats ordinary-user local `vnet run` as in scope despite its exclusion from the earlier first-slice helper design. That earlier scope restriction is explicitly revised here.
- The current helper's explicit no-workload-launch scope must be revised only for this typed launch operation.
- The existing cross-UID `/proc/<pid>/ns/net` check requires `CAP_SYS_PTRACE` under the tested Ubuntu WSL kernel; grant it only to the trusted helper service, account for its broader process-inspection authority, and clear every capability before workload exec.
