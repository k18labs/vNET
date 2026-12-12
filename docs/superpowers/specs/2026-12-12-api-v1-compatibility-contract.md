# Management API v1 Compatibility Contract

**Status:** Approved under the active full vNET build authorization
**Date:** 2026-12-12

## Intent

Make the existing `/v1` management API usable as a stable client contract. The routes and behavior already exist; the missing pieces are a machine-readable specification, an explicit compatibility policy, and an automated check that keeps the document aligned with the Axum routers.

## Design

- Add `docs/openapi-v1.json`, an OpenAPI 3.1 document for every currently registered HTTP route: liveness, Prometheus metrics, administrator routes, identity-store routes, and mTLS-only agent routes.
- Describe `/healthz` as unauthenticated, administrator endpoints as bearer-authenticated with required scope extensions, and agent endpoints as client-certificate authenticated. Mark identity and agent routes as conditionally available when their backing stores/listener are configured.
- Define the core network document, endpoint creation, enrollment, key/endpoint update, agent credential, endpoint assignment, pull/status, audit, error, and liveness schemas from the current Rust wire types and handlers. Include revision/ETag headers, idempotency, request IDs, body limits, and documented response codes.
- State that compatible `/v1` changes may add routes and optional response fields. Removing or renaming an operation, changing field types/meaning, changing auth requirements, or changing established status/header semantics requires `/v2`.
- Add a dependency-free Python CI validator that parses JSON and compares every path/method registered by the admin and agent Axum routers with the OpenAPI path/method set; it also verifies path-parameter declarations and the three security classes.

## Constraints

- Do not change runtime API behavior or authentication in this work.
- Preserve current route gating: identity routes exist only when identity storage is configured; agent routes are on the separately configured mTLS listener.
- Use only Python's standard library in the contract validator.
- Treat the Rust handlers and SDK as behavioral authority; the document must not invent semantics when code does not establish them.

## Acceptance

- The OpenAPI JSON parses and covers every routed method and path from both routers, including `/healthz` and `/metrics`.
- The validator rejects a missing route, an undocumented method, an undeclared path parameter, or incorrect security class.
- CI runs the validator, and `docs/API.md` links the machine-readable contract and compatibility policy.
- Existing Rust API behavior remains unchanged.
