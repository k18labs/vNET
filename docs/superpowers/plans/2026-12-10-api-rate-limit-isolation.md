# API Rate Limit Isolation Implementation Plan

> **For agentic workers:** Use the approved design at `docs/superpowers/specs/2026-12-10-api-rate-limit-isolation-design.md`.

**Goal:** Prevent one authenticated administrator credential from exhausting another credential's management API quota.

**Architecture:** Key mutation and enrollment fixed-window buckets by SHA-256 bearer fingerprint and rate-limit class. Expire old buckets and cap retained entries; reject new entries with 503 when capacity is full.

**Tech Stack:** Rust, Axum, SHA-256, Tokio tests.

**Spec:** `docs/superpowers/specs/2026-12-10-api-rate-limit-isolation-design.md`

## Global Constraints

- Preserve the configured per-minute limits and retry-after behavior.
- Never retain or expose raw bearer tokens.
- Keep rate-limit state bounded and fail closed at capacity.

## Review Focus

- Authenticated principal isolation: another credential continues within its own quota after the first is exhausted.
- Same credential consistency: mutation and enrollment requests continue to share their configured per-class quota.
- Capacity exhaustion: existing principals remain usable; new principals receive service unavailable.
- Expired bucket cleanup: expired identities can be admitted after their quota window.
- Idempotent replays: cached successful retries do not consume another quota unit.

### Task 1: API Limiter

**Files:** `crates/api/src/lib.rs`, `docs/API.md`

- [x] Add an API regression test that exhausts the super-admin quota and proves a second authenticated network-write credential can still mutate.
- [x] Run the targeted test and verify it fails because the credentials share a quota.
- [x] Key limiter buckets by fingerprint and limit class; cap the bucket map and clean expired entries.
- [x] Add direct tests for capacity behavior and same-principal limits.
- [x] Run API tests, Clippy and formatting.
- [x] Update rate-limit documentation and implementation status.
- [x] Commit and push the change; verify GitHub checks.
