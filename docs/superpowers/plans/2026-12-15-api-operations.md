# Durable API Operations Implementation Plan

**Goal:** Implement durable `/v1/operations` resources and revision-scoped, per-node deployment progress as required by `DESIGN.md` §10 and §11.2.

**Design:** `docs/superpowers/specs/2026-12-15-api-operations-design.md`

**Tech:** Rust workspace, SQLite controller store, Axum API, typed async SDK, OpenAPI 3.1.

## Constraints

- Keep Apache-2.0.
- Create operations atomically with each accepted desired-state revision; no operation for rejected writes.
- Preserve current authentication, authorization, idempotency, optimistic concurrency, audit, publication lock, and fail-closed dataplane semantics.
- Snapshot remote target nodes and assignment generations at mutation acceptance; bind authority revisions during publication and consume only grant-backed status reports.
- Preserve completed operation history across subsequent mutations and network deletion, within documented bounded retention.
- Keep PR #1 draft and push incremental commits after focused validation.

## Tasks

### 1. Controller schema and durable lifecycle

- Add migration for operations and targets, opaque IDs, bounded retention, indexes, and foreign-key cleanup.
- Add typed store models and transaction helpers to insert operations/targets with a desired revision.
- Integrate network apply, endpoint create/delete, network deletion, peering approval/revocation, and other routed network mutations without creating duplicate operations during idempotent replay.
- Bind accepted agent targets to authority revisions during publication; update matching targets from authenticated agent status and local reconciliation callbacks.
- Preserve existing operation records when a network name is deleted and recreated.

### 2. Authenticated API resources and mutation receipts

- Add paginated `GET /v1/operations` and opaque-ID `GET /v1/operations/{id}` under existing read scope and network-scope filtering.
- Add operation ID to successful network mutation responses using additive, documented response metadata while preserving existing fields and response codes.
- Return 404 for unknown/expired IDs and stable validation errors for malformed pagination/query values.
- Ensure API audit records and idempotency replay remain correct and do not allocate a second operation on replay.

### 3. SDK, contract, docs, and acceptance

- Add SDK operation models, list/get calls, and operation metadata on mutation results.
- Update `docs/openapi-v1.json`, API documentation, and route-parity checks.
- Add migration, transaction rollback, pagination, authorization, crash recovery, multi-node partial deployment, supersession, deletion cleanup, and idempotency tests.
- Run focused controller/API/SDK tests, complete workspace CI, OpenAPI validation, formatting, Clippy, and the relevant integration suites; update `docs/IMPLEMENTATION_STATUS.md` with exact coverage and limits.

## Acceptance checklist

- [ ] Operations and targets migrate durably on existing databases.
- [ ] Accepted mutations and operation records commit atomically at the same desired revision.
- [ ] Rejected writes create no operation; replay returns the original operation identity.
- [ ] Agent target sets are immutable snapshots and reports bind by node, generation, and authority revision.
- [ ] Local and remote target statuses yield correct aggregate states, including partial deployment.
- [ ] Operations survive controller restart, network deletion, and later name recreation.
- [ ] API scope filtering, pagination, SDK, OpenAPI, and user docs are aligned.
- [ ] Focused and full validation passes; PR branch is current on GitHub.
