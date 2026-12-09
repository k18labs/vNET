# Local Privileged Helper Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Execute the steps sequentially and keep checkboxes current.

**Goal:** Move local CLI apply and network teardown dataplane operations behind a root helper with a narrow authenticated Unix-socket protocol.

**Architecture:** The CLI sends only a network name and request ID. A root-owned helper opens its canonical database from root-owned service configuration, acquires the network writer lock, then the API publication lock, reads and revalidates current persisted desired state, and reconciles it. The operator group has explicit SQLite read/write access and is trusted for network administration. `NetworkWriter` remains the local ownership guard. Remote-authority CLI and remote agents remain on their existing authority path.

**Spec:** [Local Privileged Helper Design](../designs/2026-12-09-local-privileged-helper.md), [DESIGN.md](../../../DESIGN.md) §11.

## Constraints

- Never accept an executable, shell command, caller-selected DB path, socket path, or caller-supplied network configuration.
- Bound frame size and request duration; reject unknown fields and protocol versions.
- Authenticate Unix peer UID, host network namespace, and live process using peer credentials plus pidfd.
- Keep authorization and network mutation under the publication lock; acquire the network writer lock first, then the publication lock, matching existing endpoint/exposure CLI paths and avoiding lock inversion.
- Preserve remote ownership rejection and remote-agent behavior.

### Task 1: Helper protocol and service

**Files:** new `crates/helper-protocol` (serde-only shared DTO and framing/client), new `crates/helper` server, workspace `Cargo.toml`; tests for framing and authorization.

- [ ] Define a strict protocol with version, request ID, `ReconcileNetwork { network }`, and a response carrying the exact loaded revision/status or stable error.
- [ ] Add a root-configured service binary that binds only in its configured root-owned runtime directory and opens its configured DB.
- [ ] Authenticate configured UIDs, peer PID namespace, and pidfd liveness; apply bounded frames and deadlines. Test an authorized unprivileged UID and a denied UID.
- [ ] Under `NetworkWriter` then `PublicationLock`, load current desired state and reconcile Present or Removed state, revalidate Present config, and record/acknowledge the matching revision.
- [ ] Add unit tests for valid/invalid frames, unauthorized peers, dead peers, namespace mismatch, stale/missing state, and remote-owned networks.
- [ ] Run helper tests, workspace formatting and Clippy; commit.

### Task 2: CLI client and service operation docs

**Files:** `crates/cli/src/main.rs`, `README.md`, `docs/API.md`, new systemd unit/example service config.

- [ ] Add a bounded helper client and route local `apply` and `network delete` through it; remote-authority mode remains publication-only.
- [ ] Require the helper response revision to match the current desired revision before reporting local application success.
- [ ] Add client tests for unavailable helper, timeout, malformed acknowledgment, successful reconcile, and deletion.
- [ ] Document root-owned database/socket configuration, authorized UIDs, systemd setup, and failure behavior.
- [ ] Run focused CLI tests, formatting, Clippy; commit.

### Task 3: Linux integration and verification

**Files:** `.github/workflows/ci.yml`, `tests/integration/privileged_helper.sh`, `docs/IMPLEMENTATION_STATUS.md`.

- [ ] Start the helper against the root-configured canonical DB and socket, apply a network through the authorized unprivileged client, inspect router state, induce drift and verify repair, then delete it through the client.
- [ ] Verify remote-owned networks and unauthorized callers are rejected and host forwarding/firewall state is unchanged.
- [ ] Ensure cleanup removes service process, socket, namespaces, and temporary state on success and failure.
- [ ] Add the privileged integration to Linux CI; run it locally, workspace Clippy, formatting, and focused tests.
- [ ] Commit and push; confirm GitHub CI and CodeQL.

## Execution notes

Tasks are sequential because the CLI depends on the helper protocol and integration depends on both. Do not migrate endpoint creation, workload launch, overlay administration, or the remote agent until this first boundary passes review and CI.
