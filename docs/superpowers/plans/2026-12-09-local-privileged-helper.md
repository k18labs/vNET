# Local Privileged Helper Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Execute the steps sequentially and keep checkboxes current.

**Goal:** Move local CLI apply and network teardown dataplane operations behind a root helper with a narrow authenticated Unix-socket protocol.

**Architecture:** The CLI sends only a network name and request ID. A root-owned helper opens its canonical database from root-owned service configuration, acquires the network writer lock, then the API publication lock, reads and revalidates current persisted desired state, and reconciles it. The DB belongs to one designated operator UID; its root-owned setgid parent grants that operator group write access for SQLite WAL/SHM sidecars. The helper preserves the DB's owner and mode with `Store::open_existing`, sets umask `0007`, and shares a root:operator-group `0660` publication lock. That operator group is trusted for network administration and can directly edit DB state or replace the lock. `NetworkWriter` remains the local ownership guard. Remote-authority CLI and remote agents remain on their existing authority path.

**Spec:** [Local Privileged Helper Design](../designs/2026-12-09-local-privileged-helper.md), [DESIGN.md](../../../DESIGN.md) §11.

## Constraints

- Never accept an executable, shell command, caller-selected DB path, socket path, or caller-supplied network configuration.
- Bound frame size and socket read/write time; synchronous dataplane reconciliation may take longer. Reject unknown fields and protocol versions.
- Authenticate Unix peer UID, host network namespace, and live process using peer credentials plus `SO_PEERPIDFD`.
- Keep authorization and network mutation under the publication lock; acquire the network writer lock first, then the publication lock, matching existing endpoint/exposure CLI paths and avoiding lock inversion.
- Preserve remote ownership rejection and remote-agent behavior.

### Task 1: Helper protocol and service

**Files:** new `crates/helper-protocol` (strict shared DTO and framing), new `crates/helper` server, `crates/controller/src/lib.rs` (`Store::open_existing`), `crates/api/src/publication_lock.rs` (trusted-group constructor), workspace `Cargo.toml`; tests for framing, DB opening, shared lock permissions, and authorization.

- [x] Define a strict protocol with version, request ID, `ReconcileNetwork { network }`, and a response carrying the exact loaded revision/status or stable error.
- [x] Add a root-configured service binary that binds only in its configured root-owned runtime directory and opens its configured DB.
- [x] Authenticate configured UIDs, peer PID namespace, and `SO_PEERPIDFD` liveness; apply bounded frames and absolute socket deadlines. Test allowed and denied UIDs where Linux permits.
- [x] Open only the provisioned operator-owned DB without changing its mode and share a root:operator-group `0660` publication lock with the operator UID.
- [x] Under `NetworkWriter` then `PublicationLock`, load current desired state and reconcile Present or Removed state, revalidate Present config, and record/acknowledge the matching revision.
- [x] Add unit tests for valid/invalid frames, unauthorized peers, dead peers, namespace mismatch, stale/missing state, and remote-owned networks.
- [x] Run helper tests, workspace formatting and Clippy; implementation is ready for review.

**Database provisioning:** Configure the DB as a regular single-link file owned by a designated allowlisted operator UID with mode `0600`. Before opening SQLite, the helper validates the file and all parent directories; the DB parent must be root:operator-group, setgid, mode `02770`, and inaccessible to other users. The helper uses umask `0007` for SQLite sidecars. Membership in the operator group grants direct DB write and network-admin authority, including the ability to replace the lock file in that group-writable parent.

### Task 2: CLI client and service operation docs

**Files:** `crates/cli/src/main.rs`, `crates/cli/src/daemon.rs`, `README.md`, `docs/API.md`, new systemd unit/example service config.

- [x] Add a bounded helper client and route local `apply` and `network delete` through it; remote-authority mode remains publication-only.
- [x] Configure CLI and daemon publication writers to use the same operator-group GID through `PublicationLock::for_database_in_group`.
- [x] Require the helper response revision to match the current desired revision before reporting local application success.
- [x] Add client tests for unavailable helper, timeout, malformed acknowledgment, successful reconcile, and deletion.
- [x] Document root-owned database/socket configuration, authorized UIDs, systemd setup, bootstrap ordering, and failure behavior.
- [x] Run focused CLI/helper tests, formatting, and workspace Clippy. Changes are ready for review; not committed.

### Task 3: Linux integration and verification

**Files:** `.github/workflows/ci.yml`, `tests/integration/privileged_helper.sh`, `docs/IMPLEMENTATION_STATUS.md`.

- [x] Start the helper against the root-configured canonical DB and socket, apply a network through the authorized unprivileged client, inspect router state, induce drift and verify repair, then delete it through the client.
- [x] Verify remote-owned networks and unauthorized callers are rejected and host forwarding/firewall state is unchanged.
- [x] Ensure cleanup removes service process, socket, owned namespaces, markers, users/groups, and temporary state on success and failure.
- [x] Add the privileged integration to Linux CI; run it locally, workspace Clippy, formatting, and focused tests.
- [ ] Commit and push; confirm GitHub CI and CodeQL.

## Execution notes

Tasks are sequential because the CLI depends on the helper protocol and integration depends on both. Do not migrate endpoint creation, workload launch, overlay administration, or the remote agent until this first boundary passes review and CI.
