# SQLite Storage Ceilings Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enforce configured main-database page ceilings for controller and identity SQLite stores, with atomic failures and stable storage-exhausted API responses.

**Architecture:** Each persistence crate configures `max_page_count` in its central connection initializer, deriving the permitted page count from the live SQLite page size. SQLite full errors become typed storage exhaustion errors; the API exposes them as HTTP 507. WAL sidecar usage is documented as outside the hard page ceiling.

**Tech Stack:** Rust, rusqlite/SQLite, Axum, Cargo workspace.

**Spec:** `docs/superpowers/specs/2026-12-14-sqlite-storage-ceilings-design.md`

## Global Constraints

- Controller main database ceiling is 1,073,741,824 bytes.
- Identity main database ceiling is 536,870,912 bytes.
- Page count is `floor(byte_ceiling / actual_page_size)` with checked conversions.
- Existing database pages above the configured ceiling cause open to fail; the cap is never silently raised.
- Re-read effective `max_page_count` and `page_count` after setting the cap; fail open if either exceeds the computed ceiling.
- SQLite `SQLITE_FULL` maps to stable `storage_exhausted`; the API status is 507.
- WAL/SHM sidecars are outside the hard main-database page ceiling and may grow beyond it while checkpoints are blocked.
- Direct SQLite writers outside the vNET store connection are outside the cap enforcement boundary.
- Do not change retention policy, row quotas, dependencies, lockfiles, or Apache-2.0 license.

## Review Focus

- Existing DB uses a non-default page size — test conversion and enforce the byte ceiling.
- Existing DB already exceeds the ceiling — reject before migration or writes.
- A write grows past the page cap — return a typed error and preserve committed state.
- Disk-full and configured-page-full share SQLite `SQLITE_FULL` — error text must not claim a specific cause.
- Restored DB is reopened — inspect the effective cap on the actual restored store connection.

---

### Task 1: Controller database ceiling

**Files:**
- Modify: `crates/controller/src/lib.rs`
- Test: controller crate unit tests in `crates/controller/src/lib.rs`

**Interfaces:**
- Add `MAX_CONTROLLER_DATABASE_BYTES: u64 = 1_073_741_824`.
- Add typed `StoreError::StorageExhausted { limit_bytes: u64 }` and typed startup rejection for a database already above its configured ceiling.
- Startup rejection variant is `StoreError::DatabaseLimitExceeded { current_bytes: u64, limit_bytes: u64 }`.
- Apply a testable page-limit helper from every `Store::from_connection` call before WAL setup and migration; verify the effective cap and current page count afterward.

- [x] Write tests for non-default page-size conversion, exact page cap, first excess write failure, transaction rollback, re-open cap enforcement, existing over-limit rejection, and effective cap on a restored store connection.
- [x] Run the new controller tests and confirm they fail for absent page-limit behavior.
- [x] Implement checked page-limit calculation and connection initialization; convert SQLite `SQLITE_FULL` errors without claiming whether the configured ceiling or filesystem capacity caused them.
- [x] Run focused controller tests and format checks; confirm all new tests pass.

### Task 2: Identity database ceiling

**Files:**
- Modify: `crates/identity/src/lib.rs`
- Test: identity crate unit tests in `crates/identity/src/lib.rs`

**Interfaces:**
- Add `MAX_IDENTITY_DATABASE_BYTES: u64 = 536_870_912`.
- Add typed `IdentityError::StorageExhausted { limit_bytes: u64 }` and typed startup rejection for an already over-limit database.
- Startup rejection variant is `IdentityError::DatabaseLimitExceeded { current_bytes: u64, limit_bytes: u64 }`.
- Reuse the same behavioral contract as Task 1, with an independently implemented crate-local helper so identity initialization has no controller dependency.

- [x] Write tests for non-default page-size conversion, first excess write rollback, re-open enforcement, existing over-limit rejection, and effective cap on a restored store connection.
- [x] Run the new identity tests and confirm they fail for absent page-limit behavior.
- [x] Implement checked page-limit calculation and central identity connection enforcement, including in-memory stores.
- [x] Run focused identity tests and format checks; confirm all new tests pass.

### Task 3: API errors, backup/restore coverage, and status documentation

**Files:**
- Modify: `crates/api/src/lib.rs`
- Modify: `crates/api/src/agent.rs`
- Modify: `scripts/api_contract.py`
- Modify: `tests/test_api_contract.py`
- Modify: `docs/openapi-v1.json`
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Test: API crate tests

**Interfaces:**
- Map both storage-exhausted variants to HTTP 507 with stable code `storage_exhausted` and a bounded message.
- Preserve `storage_exhausted` when audit-start persistence fails before handler execution.
- Preserve `storage_exhausted` for wrapped `AuthorityError::Store` and `AuthorityError::Identity` causes while saying publication is pending and agents remain blocked; the source desired-state write may already be committed.
- Preserve storage exhaustion on agent pull, status, and certificate lookup failures without changing the agent error envelope.
- Add HTTP 507 / `storage_exhausted` to the machine-readable OpenAPI contract and route/security parity checker.
- Existing CLI backup/restore data and revocation checks remain covered; crate-local controller and identity tests inspect the effective cap on the actual stores opened from SQLite backup files.

- [x] Add API response tests for direct controller and identity errors and their authority-wrapped causes.
- [x] Add a middleware regression proving audit-start storage exhaustion prevents the handler from running and returns HTTP 507.
- [x] Assert the authority error body retains pending-publication/fencing language and does not claim rollback.
- [x] Add agent pull/status/certificate lookup response tests and update the OpenAPI contract/parity checker and its fixtures for HTTP 507.
- [x] Verify controller and identity crate restore tests inspect the effective `max_page_count` on the actual reopened stores.
- [x] Document the byte ceilings and the WAL/sidecar caveat in implementation status.
- [x] Run full workspace Rust tests, formatting, Clippy, Python API contract tests/parity, storage-focused Linux tests, and diff checks; only plan/spec and intended source/docs are eligible for staging.

### Task 4: Publish and verify

**Files:** branch and GitHub PR.

- [ ] Record the already-published storage ceiling implementation in this plan and push the plan update to `feature/manual-overlay-reconcile`.
- [ ] Verify the full PR CI matrix and CodeQL for the resulting commit; resolve any failures.
