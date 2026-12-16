# SQLite Storage Ceilings Design

**Status:** Proposed working design for the active vNET build  
**Date:** 2026-12-14

## Intent

Bound persistent controller and identity database growth so otherwise valid writes cannot grow either main SQLite database without limit. Enforce the ceilings at each store's central connection initialization path, including in-memory test stores, migrations, and every file reopen.

## Approaches considered

1. **SQLite page ceilings (selected):** configure `max_page_count` on each initialized store connection, computed from its actual page size. This covers every table and index, including writes that do not pass through the HTTP request parser. It does not cap temporary WAL growth while a checkpoint is blocked.
2. **Serialized request/config byte limits:** constrain selected payloads, but do not bound identity, audit, tombstone, index, or internal-write growth and do not account for SQLite page overhead.
3. **Filesystem quotas:** can impose a physical bound on database and sidecar files, but require host-specific setup and may also constrain unrelated files. vNET cannot depend on this for its built-in storage limit.

## Limits and enforcement

- Controller main database: at most 1 GiB (1,073,741,824 bytes).
- Identity main database: at most 512 MiB (536,870,912 bytes).
- Convert each byte ceiling to `floor(limit_bytes / PRAGMA page_size)` pages using checked integer conversions. Before setting the limit, read `page_count`; refuse to open a database already over its configured ceiling. After setting `max_page_count`, reread the effective ceiling and current page count; reject if the ceiling was not applied or another writer grew the logical database beyond it.
- Apply the limit in `Store::from_connection` and `IdentityStore::from_connection` before WAL configuration and schema migration, so ordinary opens, `open_existing`, migrations, and restores inherit it. Keep the different store limits local to their owning crates.
- SQLite `SQLITE_FULL` is reported as a stable `storage_exhausted` error because it may mean either the configured page ceiling or unavailable filesystem capacity. Controller API responses use HTTP 507. The message identifies both possible causes without claiming which one occurred.
- If persistent audit-event creation fails with `SQLITE_FULL` before the request handler runs, return HTTP 507 / `storage_exhausted`; do not run the mutation without its required audit record.
- If authority publication fails with `SQLITE_FULL` after desired state commits, return HTTP 507 / `storage_exhausted` with a message that publication is pending and agents remain blocked. Do not imply the desired-state mutation rolled back.
- The cap applies to the main database's logical pages. WAL/SHM sidecars and backup output are separate files; a long-lived reader can prevent WAL checkpoint/reset and allow the WAL to keep growing beyond the page ceiling. This is not a hard cap on total filesystem bytes. Direct external SQLite writers that do not use vNET's store connection are outside this enforcement boundary.
- Existing row-count quotas remain in force. This change does not alter retention, audit, tombstone, config, identity, or network behavior except when a write would exceed the database ceiling.

## Failure behavior

- A database whose logical page count exceeds the ceiling fails to open with a typed, actionable error and is not silently granted a larger ceiling. Tests assert schema and committed data are unchanged; permission hardening or SQLite WAL recovery may still alter filesystem metadata or sidecars.
- A write that reaches SQLite's page limit returns `storage_exhausted`; its transaction is rolled back and previously committed state remains readable.
- A successful database backup remains readable. Opening a restored store reapplies that store's configured page ceiling.
- The HTTP API uses status 507 and stable code `storage_exhausted` for controller and identity storage exhaustion.

## Non-goals

- A hard quota over main DB, WAL, SHM, and backup files combined.
- Automatic pruning, backup deletion, database compaction, or raising a ceiling after failure.
- Changes to the existing row quotas or to the Apache-2.0 license and dependency lockfiles.

## Acceptance

- Tests prove page-count conversion uses the real SQLite page size and never exceeds the byte ceiling.
- Tests prove first excess growth fails, leaves committed data intact, and reopening reapplies the cap.
- Tests prove an already oversized database is rejected without modifying it.
- Tests prove `SQLITE_FULL` maps to stable typed store and HTTP errors.
- Tests prove pre-handler audit storage exhaustion prevents the mutation and reports storage exhaustion; post-commit authority storage exhaustion preserves the pending-publication/fencing message.
- Tests prove agent pull/status/certificate lookup failures preserve storage exhaustion in the agent error envelope and the machine-readable OpenAPI contract includes the 507 response.
- Workspace tests, formatting, Clippy, and GitHub CI pass.
