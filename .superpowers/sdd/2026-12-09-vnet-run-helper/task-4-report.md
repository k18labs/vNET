# Task 4 — Endpoint lifecycle and workload supervision

Commit `6f718c171e9253b3d6be3db5072aa6181024d954` on `feature/manual-overlay-reconcile`.

## Service and store interfaces

`Service::run_workload(&self, &mut UnixStream, &PeerIdentity, RunWorkload) -> io::Result<()>` handles decoded workload requests. Reconciliation requests and undecodable initial frames retain their JSON responses. A decoded workload request receives typed errors, including allowlist denial and invalid version. A root peer cannot launch through the trampoline.

`Service::launch` takes the network writer and then the publication lock. It checks the local writer ownership marker, controller authority, network configuration and existing endpoint allocations, and revalidates the peer before allocation. It creates and reconciles the endpoint, pins its named namespace and supplies the child stdio endpoints to the established trampoline interface. It records the verified, still-waiting child before calling `Prepared::start`. Both locks remain held until exec succeeds or failure rollback finishes.

`RunSession` contains the invocation UUID, full `Endpoint`, PID, unsigned start time and boot ID. SQLite also retains the ID column for existing readers and checks it against the deserialized snapshot. Migration can reconstruct an earlier ID-only row from a live endpoint, an endpoint tombstone, or the endpoint list on a network tombstone. An unrecoverable legacy row blocks startup for operator intervention.

`run::supervise(&mut UnixStream, StartedWorkload, cleanup) -> io::Result<()>` owns the child on its original handler thread, sends Started after successful exec, and uses poll on the control socket, pidfd and pipe/PTY descriptors. Input framing is incremental, with one pending stdin frame and at most two 8 KiB output chunks before applying backpressure. Separate pipes preserve stdout/stderr. Interactive work uses a PTY slave on all three descriptors and relays resize to the master. StdinEof closes the noninteractive input pipe or sends the configured PTY EOF character. The socket stays open in both directions through Exit. Terminal raw mode and restoration on the operator's terminal belong to the CLI.

Signals target the child's process group. On disconnect or relay error the supervisor sends TERM, waits 500 ms, sends KILL and then reaps. It retains the leader PID until signaling finishes, even if the leader exits during grace. At normal leader exit it drains already-buffered output without waiting indefinitely on inherited descriptors. The service has 16 request workers and permits 15 active workload handlers, leaving a worker for reconciliation. An additional launch receives StartError(LaunchFailed).

## Cleanup and restart

Cleanup acquires the writer followed by publication, requests removal by endpoint incarnation, reconciles, and clears the run record only after success. Namespace and router-interface names derive from network/name, so cleanup checks both live and pending replacements before touching resources by name. When the ordinary tombstone has already been acknowledged and the name has no replacement, the saved snapshot supplies the endpoint for direct kernel cleanup. A post-exit cleanup failure sends SessionError(CleanupFailed) followed by the original Exit status.

Before binding the socket, recovery compares the kernel boot ID and the start-time field of the recorded PID, parsing the stat fields after the last closing parenthesis. A matching live process prevents startup. A dead child, zombie, different boot, or different start time permits exact-incarnation cleanup. Procfs errors other than absence block recovery. Recovery sends no signals.

## Verification

- RED on the starting helper. The new privileged workload probe received JSON (first byte 0) when it expected the Started frame. A later preflight regression also went RED when an existing endpoint referred to a missing subnet. The handler now reuses the dataplane's existing allocation validator, and the test verifies the network revision stays unchanged.
- GREEN in Ubuntu WSL. `cargo test -p vnet-controller -p vnet-helper -p vnet-dataplane` passed 36 controller, 23 helper and 32 dataplane tests. The default dataplane run skipped 15 root-only tests. The helper tests include current, stale, zombie and reaped process identities, partial input during workload output, and reserved request capacity. The store migration test recovers an ID-only record from a tombstone.
- `bash tests/integration/privileged_helper.sh /var/tmp/vnet-target/debug/vnet /var/tmp/vnet-target/debug/vnet-helper` passed as root against an allowlisted non-root operator. It covered argv boundaries, cwd/env, separate pipes and EOF, PTY input/output/resize, launch failure, numeric and signal exit status, and client disconnect. A group leader handled TERM and its child ignored TERM, verifying group escalation after leader exit.
- A Linux write lease actually blocked open_exec after the trampoline's continue byte. While the kernel held exec there, the probe found the durable record and both locks, and the client had received no Started frame. Releasing the lease allowed Started and Exit.
- The same harness exercised concurrent endpoint deletion/recreation, denied UID and remote authority, malformed desired state, helper-process SIGKILL, startup refusal with a matching live process, safe recovery with that process occupying a reused PID, and kernel cleanup from the saved snapshot after tombstone acknowledgment. An injected SQLite acknowledgment failure preserved the record and tombstone, returned SessionError then Exit(41), and retried successfully on restart. Host forwarding and normalized host firewall snapshots matched before and after.
- `bash tests/integration/privileged_trampoline.sh /var/tmp/vnet-target/debug/deps/privileged_trampoline-aa5303ee6584477a /var/tmp/vnet-target/debug/deps/vnet_dataplane-0ea5c84bfaf4f51d` passed as root. Its new fixture confirmed that exiting only the spawning thread kills its workload with SIGKILL while the helper process remains alive. The existing unit capability profile and subprocess restrictions passed.
- `cargo clippy -p vnet-controller -p vnet-helper -p vnet-dataplane --all-targets -- -D warnings`, scoped `cargo fmt --check`, the helper binary build, `bash -n tests/integration/privileged_helper.sh` and `git diff --cached --check` passed. WSL builds used `CARGO_TARGET_DIR=/var/tmp/vnet-target`. Verification was scoped to Task 4.

## Review fix round 1

This round supersedes the initial launch, recovery and stdin-window descriptions above. It addresses all three findings from review of `6f718c171e9253b3d6be3db5072aa6181024d954`.

### Atomic allocation and crash recovery

`Store::create_endpoint_for_run(network, subnet, name, invocation_id)` writes the endpoint, advances its network revision and inserts the full-snapshot cleanup intent in one immediate SQLite transaction. The intent has `RunSession.process = None`. Preparation happens under the existing writer and publication locks. `Store::attach_run_process(&session, &process)` conditionally fills the PID, start time and boot ID once, before the exec ACK. A failed launch clears its intent only after successful cleanup. The schema upgrade preserves older attached invocations and permits childless intents.

Startup reacquires both locks and re-reads the specific invocation before checking its process. This covers a competing helper that attached a child or completed cleanup while startup waited for the writer. A childless intent goes directly through exact-incarnation cleanup. For an attached process, startup checks boot ID, reads its start time, opens a flags-zero process pidfd, and checks start time again. Polling that descriptor detects whole-thread-group exit, including a dead leader with surviving threads. Recovery sends no signals.

### Wire contract for the Task 5 client

- `Started` grants 65,536 bytes of initial stdin credit. Deduct every `StdinData` payload length from the remaining credit. Only read and send more stdin within that allowance.
- `StdinCredit(n)` is helper-to-client type 11 with exactly four payload bytes containing a big-endian unsigned integer. Each increment must be 1 through 65,536. Add the increment to the remaining credit, rejecting totals above 65,536. Credits already in flight can arrive after client EOF.
- A client with zero credit continues receiving server frames and sending signals, resize and EOF. These control frames consume no credit. The helper reads controls while stdin is blocked and retains at most one 65,536-byte stdin window. It returns credit as it writes to child stdin or discards data for a closed child input. EOF follows all queued stdin. An over-credit header produces `SessionError(InvalidRequest)` and the resulting workload status.

### Regression evidence

- RED on the reviewed helper. Injecting a failing run-record insert produced `endpoint allocation committed before intent`. `cargo test -p vnet-helper recovery_blocks_when_zombie_leader_has_a_live_thread` failed with `group leader exited while another workload thread was alive`. Filling a 4 KiB pipe produced `signal stranded behind blocked stdin`.
- GREEN under Ubuntu WSL. A private executable lease paused the helper during namespace-local forwarding configuration. An independent database reader observed the committed endpoint and all three NULL process columns. Killing the test helper/process group at that moment and restarting it removed the endpoint, tombstone and intent. The reused-PID fixture now uses a zombie leader with a live thread. Startup refused the exact identity and left that process alone after changing the recorded start time.
- The helper delivered TERM behind a full stdin window, delivered resize through a full raw PTY, and returned `SessionError(InvalidRequest)` for a second uncredited window. A 288,000-byte pipe round trip verified replenishment, ordered EOF and exact output bytes. Existing replacement, cleanup-failure, exec-lock and firewall/forwarding checks also passed.

### Commands and results

Ran the following in Ubuntu WSL with `CARGO_TARGET_DIR=/var/tmp/vnet-target` for Cargo builds and tests.

- `cargo test -p vnet-controller -p vnet-helper-protocol -p vnet-helper -p vnet-dataplane -p vnet-cli --quiet` returned 154 passed, 0 failed and 36 ignored, including 37 controller, 20 protocol and 24 helper tests.
- `cargo build -p vnet-cli --bin vnet -p vnet-helper --bin vnet-helper` returned `Finished dev profile`.
- As root, `bash tests/integration/privileged_helper.sh /var/tmp/vnet-target/debug/vnet /var/tmp/vnet-target/debug/vnet-helper` returned `privileged helper integration passed (workload relay, exec locking, disconnect, recovery, reconciliation, unchanged host forwarding/firewall)`. The shell reported the deliberately killed fixture helper during crash injection.
- As root, `bash tests/integration/privileged_trampoline.sh /var/tmp/vnet-target/debug/deps/privileged_trampoline-b47b3bb31f3f35e9 /var/tmp/vnet-target/debug/deps/vnet_dataplane-1a868df006e16c79` returned `1 passed; 0 failed`, followed by the allowlisted-peer and five-empty-capability-set assertions and `Five dataplane and two overlay utility invocations had CapEff/Prm/Inh/Bnd/Amb = 0x20340b.`
- `cargo clippy -p vnet-controller -p vnet-helper-protocol -p vnet-helper --all-targets -- -D warnings`, `cargo fmt -p vnet-controller -p vnet-helper-protocol -p vnet-helper --check`, `bash -n tests/integration/privileged_helper.sh` and `git diff --check` exited 0.
