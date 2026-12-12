# Endpoint Resource Limit Implementation Plan

> **For agentic workers:** Implement the approved design in `docs/superpowers/specs/2026-12-10-endpoint-resource-limit-design.md`.

**Goal:** Bound endpoint-backed state and dataplane resources per network.

**Architecture:** Enforce `MAX_ENDPOINTS_PER_NETWORK = 1_024` inside the immediate SQLite transactions used by native, `vnet run`, and Docker endpoint allocation. Count active endpoint rows and removal tombstones; exclude unbound Docker leases.

**Tech Stack:** Rust, SQLite transactions, Axum, Docker Engine plugin protocol.

**Spec:** `docs/superpowers/specs/2026-12-10-endpoint-resource-limit-design.md`

## Global Constraints

- Keep the 1,024 limit per network and enforce it transactionally.
- Count endpoint cleanup tombstones until acknowledgment.
- Leave unbound Docker IPAM leases available as leases without counting them as endpoints.
- Return stable API error `409 endpoint_limit_exceeded`.

## Review Focus

- Allocation at the boundary: the 1,024th endpoint succeeds and the next allocation fails.
- Concurrent allocation: competing requests at the boundary cannot both exceed the ceiling.
- Pending cleanup: moving an endpoint to the tombstone table does not free quota before cleanup acknowledgment.
- Docker binding: Docker endpoint creation checks the same quota, while an unbound IPAM lease is not an endpoint.
- `vnet run`: its shared allocator enforces the same ceiling before creating a durable run session.

### Task 1: Transactional Controller Quota

**Files:** `crates/controller/src/lib.rs`, `crates/api/src/lib.rs`, `crates/helper/src/linux/docker.rs`, `docs/API.md`, `docs/IMPLEMENTATION_STATUS.md`

- [x] Add a controller test for boundary, concurrent native allocation, tombstone retention, and Docker binding at capacity.
- [x] Run the targeted test and verify it fails because no endpoint ceiling exists.
- [x] Add the shared typed error and count check to both native and Docker endpoint transactions.
- [x] Add stable API mapping and assert `409 endpoint_limit_exceeded`.
- [x] Run controller/API tests, Clippy and formatting; rerun the Docker and remote-agent acceptance where relevant.
- [x] Document the ceiling and status evidence.
- [ ] Commit, push and verify GitHub checks.
