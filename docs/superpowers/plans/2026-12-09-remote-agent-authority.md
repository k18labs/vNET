# Remote Agent Authority and Policy Leases Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task by task. Steps use checkbox syntax for tracking.

**Goal:** Let an authenticated Linux agent reconcile assigned policy and membership and enforce them for the duration of a controller lease, including during controller or agent failure.

**Architecture:** Store immutable node authority snapshots in the controller. Use a dedicated mutual TLS listener to let a provisioned agent fetch its current revision and report its observed and applied revisions. The agent stages changes behind a kernel forwarding guard and arms the guard only for the remainder of a current grant.

**Tech stack:** Rust, SQLite, rustls, Axum, Linux network namespaces, WireGuard, nftables.

**Spec:** [Remote Agent Authority and Policy Leases](../designs/2026-12-09-remote-agent-authority.md) and [DESIGN.md](../../../DESIGN.md) §§4.3–4.4, 6.2, 10, 11.2, and 13.

## Global Constraints

- Use Apache-2.0, workspace Rust version and versioned APIs.
- Preserve local reconciliation for routers outside remote management. A remote router stays under remote authority until explicitly released.
- Publish authority for a consistent combination of policy, endpoint assignments, and active membership. Never reuse a controller sequence after assignment withdrawal or recreation.
- Require authenticated and separately scoped access for agent requests. Private WireGuard and TLS keys stay on their hosts.
- A kernel gate enforces the configured deadline for both IPv4 and IPv6, even with the agent stopped. All dataplane transitions use the router writer lock.
- Gate all remotely managed traffic behind completed firewall, endpoint, DNS, and overlay application. Preserve namespace isolation and existing protected route handling.

## Review Focus

- Revoked or foreign credentials cannot pull or publish status, including on reused TLS connections. Task 2.
- Invalid, late, replayed, stale or equivocated authority cannot extend enforcement. Tasks 1 and 4.
- A lost agent or controller cannot leave stale dual-stack or established flows active past the bound. Tasks 3 and 5.
- An unsuccessful revision or early expiry cannot open a route with incomplete policy or peer state. Tasks 3 and 4.
- Network recreation, host restart, concurrent local commands, and out-of-order per-node reports preserve ownership and status. Tasks 1, 2, 3 and 5.

## Task 1. Publish immutable node authority and track per-node status

**Files:** Create `crates/core/src/authority.rs` and `crates/controller/src/authority.rs`. Export modules from the crates' `lib.rs` files. Extend `crates/identity/src/lib.rs` and the existing API/CLI mutation entry points for consistent publication.

**Interfaces:** Define `AuthorityRevision`, `AuthoritySnapshot`, `AuthorityPayload::{Present, Withdrawn}`, `PullRequest`, `LeaseGrant`, and `AgentStatusReport`. `AuthoritySnapshot` binds controller, node, network, revision, and canonical payload digest. `LeaseGrant` binds the challenge and grant ID to the snapshot and an explicit duration for `Present`. Use controller store operations `publish_authority`, `current_authority`, `issue_lease` and `record_agent_status`. Keep current local status in its existing table.

- [ ] Add `authority_revision_survives_withdrawal_recreation_and_restart` and `authority_publish_is_consistent_across_policy_and_membership` regressions. Assert that a no-change publish returns the same immutable revision and that an uncommitted or inconsistent view cannot produce a grant. Inject interruption after the policy or identity write and before final publication. Restart and verify the dirty assignment cannot renew until publication has recovered.
- [ ] Add `agent_status_rejects_unissued_revision_and_obsolete_report` and `agent_status_is_scoped_per_node`. Check invalid applied/observed ordering, same-revision out-of-order reports, and distinct nodes with different applied revisions.
- [ ] Run the focused controller tests to observe the regressions before implementation.
- [ ] Add transactional durable allocation for controller authority revisions, immutable snapshots, assignments, grants and node reports. Reuse existing validation and membership queries. Give policy and identity writers one locked publication boundary with a durable dirty assignment marker. Serialize lease issuance against that boundary and refuse renewal when publication or credential checks fail. Bind grants to a bounded retention horizon so expired IDs cannot grow the database indefinitely.
- [ ] Run the targeted controller, core and identity checks. Confirm SQLite restart and recreation cases exercise the file-backed production path. Commit the authority model and storage.

## Task 2. Expose authenticated pull and report routes

**Files:** Create `crates/api/src/agent.rs`. Update `crates/api/src/lib.rs` and `crates/cli/src/daemon.rs` to serve the dedicated mTLS agent router.

**Interfaces:** `POST /v1/agent/pull` accepts a `PullRequest` and returns a `LeaseGrant` or scoped withdrawal. `POST /v1/agent/status` accepts an `AgentStatusReport`. Both use node credentials derived from the mTLS peer certificate, with request size and rate limits. An administrator can provision or revoke operator-assigned node credentials through controller configuration or a protected admin-only path. Node identity in any payload must match the authenticated principal.

- [ ] Add transport tests `agent_tls_rejects_missing_foreign_and_revoked_credentials` and `agent_routes_enforce_network_scope_and_no_admin_access`. Check a credential revoked on an already-open connection and prove a shared admin bearer cannot impersonate an agent.
- [ ] Add `agent_pull_binds_fresh_challenge_and_authenticated_node` and `agent_status_cannot_write_another_node_report`. Check malformed input and body limits.
- [ ] Observe failing tests, then wire TLS certificate identity to the authenticated request context through a trusted connection path. Authorize against the active node/network mapping for every request before issuing grants or recording status.
- [ ] Run API and daemon tests, including real TLS handshakes. Commit the scoped listener and API.

## Task 3. Implement the kernel forwarding guard and router ownership

**Files:** Create `crates/dataplane/src/authority.rs`. Update the guarded reconciliation paths in `crates/dataplane/src/lib.rs`, `crates/cli/src/main.rs`, and any agent/local caller that opens a router or changes its overlay. Add a Linux namespace test in `crates/dataplane/tests/remote_authority.rs`.

**Interfaces:** `RemoteRouter` is a guard handle validated against the router ownership marker under the network writer lock. `prepare_remote_router` persists ownership and installs a closed guard. `close`, `inspect`, and `arm(remaining: Duration)` operate under that lock. Reuse the existing fail-closed firewall table and keep the lease table separate. A normal local entry point must reject remote ownership before mutation. The remote reconciliation path uses the validated handle without recursively taking the same lock.

- [ ] Add `guard_expires_for_ipv4_ipv6_and_established_flows_without_agent` and `guard_blocks_old_or_unready_router`. Exercise actual namespace packet forwarding, guard integrity, and recovery with a new grant.
- [ ] Add `local_commands_cannot_reopen_remote_router` and `remote_marker_survives_failed_apply_and_restart`. Check all existing router mutation entry points affected by the ownership marker.
- [ ] Observe failing cases, then implement ownership locking, install-time default drop, atomically expiring family permissions, and guard inspection. Treat kernel capability, timeout or guard integrity failure as unavailable enforcement. Keep host forwarding untouched. Verify supported kernel timeout behavior, including resume or an enforced platform restriction.
- [ ] Run the privileged namespace checks on the supported Linux environment. Commit the dataplane authority guard.

## Task 4. Wire agent polling, validation, application and renewal

**Files:** Create `crates/agent/src/authority.rs`. Update `crates/agent/src/main.rs` and `crates/agent/src/lib.rs`. Reuse `crates/overlay/src/reconcile.rs` and move shared overlay setup from `crates/cli/src/main.rs` into an existing appropriate library boundary if needed.

**Interfaces:** Remote mode takes explicit controller trust, node credentials, network, local WireGuard key, and maximum acceptable duration. The agent uses the pulled snapshot to build the existing validated dataplane and overlay inputs. Persist `AcceptedAuthority { controller, node, network, revision, digest }` durably before arming. Compute remaining grant from the start of the one in-flight, challenge-bound request and subtract the full time spent staging it. The persisted record cannot arm a lease.

- [x] Add deterministic clock tests `late_or_replayed_grant_cannot_renew`, `invalid_revision_or_identity_does_not_extend_lease`, `expiry_during_apply_never_arms` and `same_revision_renews_only_when_healthy`. Check valid refresh during active traffic, withdrawal, apply failure, restart without controller, and controller identity or sequence rollback.
- [x] Add `remote_agent_reports_observed_applied_and_expired_states`. A failed operation reports the attempted revision and retains the previous applied value. A report transmission failure cannot grant or extend permission.
- [x] Observe regressions, then implement one bounded authenticated poll with a fresh challenge and strict response pairing. Stage changed authority under the closed guard, reuse existing dataplane/overlay validation, and report status after checking the kernel gate. Close the gate before withdrawing the owned tunnel. On valid same-revision renewal, inspect the expected owned state before refreshing the latch.
- [x] Run agent, overlay and local reconciliation checks. Commit the remote agent path. (Implementation and focused tests are ready; final integration commit/CI is tracked by the parent task.)

## Task 5. Verify the complete path on two separate Linux kernels

**Files:** Create `tests/integration/remote_agent_authority.sh` and its two-host or two-VM setup notes. Update `docs/API.md`, `docs/IMPLEMENTATION_STATUS.md`, and the Linux CI configuration where the environment supports the checks.

- [x] Run the same-kernel two-host emulation in `tests/integration/remote_agents.sh` for policy propagation, endpoint route and address drift repair, tunnel loss/recovery, bounded controller outage, SIGKILL/restart from the same accepted-state file while the controller is offline, lease-gate expiry, fresh-authority recovery, agent expiry/recovery, and credential revocation. The harness isolates both current and legacy remote-router ownership metadata per simulated host. This provides Linux integration evidence but does not complete the separate-kernel acceptance below.
- [x] Add a same-revision endpoint readiness check for endpoint link pairing, assigned addresses and endpoint/router network routes. Privileged dataplane coverage verifies link and address drift detection; the remote-agent emulation observes link/address repair before traffic resumes.

- [ ] Run both nodes from separate credential files, agent state databases and host network namespaces. Verify a permitted encrypted flow reaches the assigned remote endpoint and a denied flow stays blocked. Verify status reads show each node separately. Change policy or revoke a member and observe automatic propagation and termination of an affected established flow.
- [ ] Disconnect the controller and measure traffic before and after the existing deadline. Kill an agent and confirm the affected traffic stops by that deadline for both address families. Recover from fresh authority, and demonstrate that neither an old response nor a manual local reconcile opens forwarding.
- [ ] Verify startup, credential mismatch, downtime, delayed deployment and partial failure cases from the design. Preserve run evidence and document supported kernel/version requirements, operator-configured lease duration and the remaining cross-host acceptance gaps.
- [ ] Run workspace formatting, Clippy and tests, then the privileged namespace and two-host checks. Commit evidence and request whole-branch review before describing remote authority as supported.
