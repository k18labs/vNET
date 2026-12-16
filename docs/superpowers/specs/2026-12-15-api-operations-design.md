# Durable API Operations Design

**Status:** Proposed implementation of the repository's target architecture in `DESIGN.md` §10 and §11.2
**Date:** 2026-12-15

## Intent

Expose durable, queryable operation resources for asynchronous management API mutations. A successful write means desired state was committed; it does not mean every local or remote dataplane has applied it. Each operation is bound to the exact desired revision and records deployment progress for the local reconciler and every remote node that was assigned at acceptance time.

## API behavior

- A successful network or endpoint mutation preserves its established HTTP status and response fields, and includes a stable opaque `operationId` in documented response metadata. Existing `/v1` clients remain compatible.
- `GET /v1/operations/{operationId}` returns the operation, its network, desired revision, kind, accepted/completed timestamps, aggregate state, and per-target results.
- `GET /v1/operations?network=...&limit=...&before_id=...` lists newest operations with bounded pagination. Read authorization is unchanged. Operation IDs are opaque and are not treated as authorization; network-scoped credentials may see only operations for networks they can read.
- Aggregate states are `pending`, `running`, `succeeded`, `partially_succeeded`, `failed`, and `superseded`. Pending publication or an absent/stale node report remains pending/running, never succeeded. A newer desired revision supersedes outstanding targets only when the newer state actually makes the old target obsolete; it does not rewrite completed history.
- Per-target status identifies the target kind (`local` or `agent`), node identity for agents, expected authority revision when published, observed/applied revisions, status, error, and update time. Endpoint IDs, addresses, credentials, keys, and packet details are not copied into operation records.

## Persistence and transaction boundaries

Add `operations` and `operation_targets` tables through the controller's existing transactional migration path. Use a monotonic database ID for pagination plus a cryptographically unpredictable opaque public ID. Retain bounded operation history and its targets together; deletion must not remove a parent while a retained target references it.

Every network mutation that changes desired state must create its operation in the same SQLite transaction that commits that revision. Rejected or stale writes create no operation. Network deletion records its tombstone revision and cleanup operation before the live network row is removed. Mutations that affect two networks (peering) create one operation per affected network or one explicitly multi-network operation with independently scoped targets; response and authorization semantics must be consistent.

At acceptance, snapshot the local target and the remote `authority_assignments` `(node, generation)` set for the affected network. Authority publication binds each matching target generation to the resulting authority snapshot revision. Later assignment changes cannot add/remove targets from an already accepted operation. `record_agent_status` advances only the matching node target when its report is backed by a current issued grant and matches the operation's bound authority revision. Local `record_reconciliation` advances the matching network/revision target. Reports for later revisions cannot rewrite earlier operation results.

Operation query results are assembled from durable operation and target rows. They do not infer success from audit completion, HTTP status, desired-state persistence, current aggregate network status, or a newer unrelated agent report.

## Failure and recovery behavior

- A process crash after the mutation transaction leaves a durable pending operation.
- Publication failure leaves affected agent targets pending and agents fenced by the existing dirty-assignment behavior; recovery binds targets when publication completes.
- Local apply failures and agent `degraded`, `expired`, or `withdrawn` reports update target state and error text without leaking secrets.
- Newer revisions may mark unresolved older targets `superseded` only after the new desired state is durably committed. Completed target history is immutable.
- Network deletion operations remain queryable after the network row and current reconciliation status disappear.
- Retention is bounded and deterministic. Removing expired operation history must not affect desired state, audit retention, authority grants, or cleanup tombstones.

## Acceptance

- Migration tests open both a fresh database and pre-operations database, including interrupted/reopened controller state.
- Each network API mutation creates exactly one durable operation per defined operation scope in the same desired-state transaction; stale revisions, validation errors, and authorization failures create none.
- A kill/reopen test between desired-state commit and publication/reconciliation retains a pending operation and later completes it from normal publication and status reporting.
- Multi-agent tests report `running` while one node is pending, `partially_succeeded` when one target fails while another applies, and `succeeded` only after all required targets apply the expected revision.
- A newer mutation cannot cause an older target to be falsely reported applied; superseded and completed history remains queryable.
- Network deletion remains queryable through cleanup completion. Pagination, retention bounds, authorization filtering, and opaque IDs are tested.
- The Rust SDK, OpenAPI contract, API docs, and route-parity checks cover list/get resources and operation IDs returned by writes.
- Apache-2.0 remains the repository license. No dataplane policy or fail-closed behavior is weakened.

## Explicitly out of scope

Multi-controller consensus, streaming operation events, arbitrary cancellation, packet-level telemetry, and endpoint-specific operation history.
