# Management API v1 Compatibility Contract Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Publish and continuously validate a machine-readable, stable contract for every existing vNET HTTP API route.

**Architecture:** Maintain an OpenAPI 3.1 JSON document beside the API guide. A standard-library Python validator parses the spec and extracts the routes/methods and path variables from the two Axum router sources. CI runs the validator so runtime route changes cannot silently leave the published contract stale.

**Tech Stack:** OpenAPI 3.1 JSON, Python 3 standard library, GitHub Actions.

**Spec:** [2026-12-12-api-v1-compatibility-contract.md](../specs/2026-12-12-api-v1-compatibility-contract.md)

## Global Constraints

- Do not change runtime API behavior or authentication.
- Identity routes remain conditional on identity storage; agent routes remain on the separately configured mTLS listener.
- Use only Python's standard library in the validator.
- Rust handlers and SDK behavior are authoritative.

## Review Focus

- A nested Axum route expression or method chain could be missed by the route parser; test multiple methods and nested expressions.
- An OpenAPI template path could omit or rename a variable; validate exact path-variable sets for each operation.
- The admin and mTLS routers have different authentication and error behavior; validate their security classification independently.
- Health and metrics are non-JSON special cases; keep health unauthenticated and metrics bearer-protected with Prometheus content type.
- Identity routes are conditional; include them in the contract while documenting their configuration gate.

---

### Task 1: Add validator tests first

**Files:**
- Create: `tests/test_api_contract.py`
- Create: `scripts/api_contract.py`

**Interfaces:**
- `extract_routes(source: str) -> dict[str, set[str]]`
- `validate_contract(contract: dict, sources: dict[str, str]) -> list[str]`

- [x] Test extraction of `.route()` paths and chained HTTP methods with nested handler calls.
- [x] Test a contract mismatch, undeclared path parameter, and wrong security class.
- [x] Run the focused Python tests and observe the expected import/implementation failure.

### Task 2: Implement route parity validator

**Files:**
- Modify: `scripts/api_contract.py`
- Test: `tests/test_api_contract.py`

- [x] Extract each Axum route call with a small balanced-parenthesis scanner that ignores quoted strings and comments.
- [x] Parse the OpenAPI JSON, compare exact path/method pairs, validate template parameters, and check liveness/admin/agent security classes.
- [x] Run the focused Python tests and verify they pass.

### Task 3: Publish the OpenAPI contract

**Files:**
- Create: `docs/openapi-v1.json`
- Modify: `docs/API.md`
- Test: `tests/test_api_contract.py`

- [x] Add all admin, identity, agent, health and metrics operations with schemas and established response/header semantics.
- [x] Add explicit `/v1` compatibility rules, scope metadata, configuration gates, and authentication requirements.
- [x] Link the spec from the API guide.
- [x] Run the validator against the actual Rust router sources and fix every mismatch.

### Task 4: Enforce in CI and commit

**Files:**
- Modify: `.github/workflows/ci.yml`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

- [x] Add `python -m unittest tests/test_api_contract.py -v` and `python scripts/api_contract.py` to the Rust job.
- [x] Record the stable API contract and route parity gate in implementation status.
- [x] Run the focused contract validator, Python syntax compilation, and `git diff --check`.
- [x] Commit and push only the scoped contract, validator, documentation and CI files.


## Completion Evidence

- Focused tests: python -m unittest tests/test_api_contract.py -v (7 passed).
- Runtime route parity: python scripts/api_contract.py (25 paths, 31 operations).
- Syntax: python -m py_compile scripts/api_contract.py tests/test_api_contract.py passed.
- Whitespace: git diff --check passed.
- Runtime API behavior was unchanged; the contract records the existing optional If-Match behavior on network apply and numeric quoted/unquoted revision syntax.
