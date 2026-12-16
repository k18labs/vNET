# WireGuard Interface Creation Crash Recovery Plan

**Goal:** Make local WireGuard overlay reconciliation recover safely when its process dies between kernel link creation and ownership receipt publication.

**Architecture:** Extend the root-owned overlay ownership journal with a durable, validated creation intent. Publish it before creating the interface; include its unpredictable requested ifindex and group as creation-time `ip link add` attributes. Immediately apply the unpredictable alias while the device remains in its original socket namespace, before moving it. Before alias application, recover only the WireGuard link matching name, requested ifindex, group, and socket namespace inode. After alias application, retain the requested index and group checks through the move, and require the alias, WireGuard kind and expected namespace inode. The move omits the optional ifindex argument because iproute2 5.15 rejects it for `link set`; Linux preserves the current ifindex when free in the destination namespace, and the target-side identity check rejects any changed index before a receipt is published. Keep each outstanding mutating utility synchronized with retry and retirement if the parent dies, including configuration and withdrawal operations after receipt publication. Convert the intent to the current receipt format durably before applying mutable tunnel state. A stale intent with no corresponding link is discarded safely. Never infer ownership from a reusable interface name alone.

**Tech Stack:** Rust workspace, Linux `ip`/`wg`, network namespaces, existing root-owned `/run/vnet-overlay-owners` receipt directory, privileged Linux integration harness.

**Spec:** `docs/superpowers/specs/2026-12-15-wireguard-create-crash-recovery-design.md`; existing constraints in `docs/superpowers/specs/2026-12-14-local-overlay-watcher-design.md` and `docs/superpowers/plans/2026-12-08-overlay-reconcile-cli.md`.

## Global Constraints

- License remains Apache-2.0.
- WireGuard interfaces and routes remain inside the private network router namespace; the UDP socket remains in the root namespace.
- Authorized identity prefixes remain the only source of peer routes; private key bytes never enter argv, logs, persistent intent/receipt data, or temporary files.
- Preserve namespace and object identity checks. A same-name foreign or ambiguous interface must remain untouched.
- Preserve default-deny policy, network ownership markers, and bounded remote lease gates; recovery must not open traffic before normal reconciliation is complete.
- Preserve existing manual command and opt-in watcher behavior outside the interruption-recovery path.
- No new crate is needed.

## Task 1: Durable intent and verified recovery

**Files:** `crates/overlay/src/backend.rs`, `crates/overlay/src/backend/ownership.rs`, related unit tests, `tests/integration/privileged_helper.sh`, `docs/IMPLEMENTATION_STATUS.md`.

Implement a durable pre-creation intent containing interface name, owner, target and socket namespace inode identities, an unpredictable nonzero requested ifindex, an unpredictable nonzero link group, and an unpredictable alias marker. Supply ifindex and group on `ip link add` atomically with creating the WireGuard link. Immediately set the alias in the socket namespace before moving the interface. Make recovery idempotent across process death before create, after create but before alias, after alias, after move, and after receipt publication. Before alias application verify exact interface name, ifindex, group, WireGuard kind, and socket namespace identity; afterward verify the same creation identifiers, the alias, WireGuard kind and namespace identities before adopting it. If an intent has no matching link in either expected namespace, safely clear it and retry creation. Reject a foreign/replaced link without deleting or mutating it. Convert to the established receipt durably before any address/peer/route/up changes.

Acceptance must inject abrupt process termination before creation, after creation but before alias application, after alias application, after the namespace move, and after receipt publication; the next reconcile must restore allowed encrypted traffic. Also cover an abandoned intent without a link, a foreign same-name link, object replacement, namespace replacement, and revocation cleanup after recovery. Keep key material out of all persistent records.

- [x] Add failure-injection coverage for every creation/recovery transition and expected foreign-object rejection.
- [x] Implement the intent/recovery protocol using existing root-owned journal and namespace lock behavior.
- [x] Run focused overlay tests and privileged recovery integration; assert both traffic recovery and foreign-link preservation.
- [x] Run formatting, Clippy, workspace tests, and relevant privileged integration suites.
- [x] Update implementation status with measured kernel and acceptance scope.
- [x] Extend the crash-recovery connectivity scenario to IPv6 workload addresses and run it in both QEMU workload-family jobs; verify IPv4 and IPv6 recovery on the available WSL kernel.
- [x] Commit and push to `feature/manual-overlay-reconcile`.
- [ ] Verify PR and CodeQL CI on the pushed head; the current run is still in progress.
