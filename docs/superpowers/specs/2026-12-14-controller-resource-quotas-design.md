# Controller Resource Quotas Design

**Status:** Implemented using the delegated fixed-limit default

## Intent

Bound controller work and persisted desired state so one operator or malformed configuration cannot grow network, validation, snapshot, or firewall inputs without limit. The user asked for vNET to be built from `design.md` and previously delegated routine technical choices to Codex. The fixed-limit approach was selected using the user’s delegated “use your judgment” guidance.

## Goals

- Enforce documented limits consistently for CLI and API configuration writes.
- Reject over-limit writes before committing any desired-state mutation.
- Keep replacement of an existing network possible while the controller is at its network limit.
- Return a stable machine-readable error that names the exhausted resource and limit.

## Non-goals

- Add runtime-editable quota configuration, migrations, or quota administration APIs.
- Change the existing 1,024 endpoint-per-network cap.
- Add time-based cleanup for endpoint/network tombstones that still require acknowledgment.
- Claim that quotas replace request-size limits or host resource controls.

## Approaches

1. **Fixed documented limits in shared validation and the controller transaction (selected working assumption).** This keeps CLI and API behavior consistent and prevents race-prone count checks. Limits require a software update to change.
2. **Operator-configurable quotas.** This gives deployments flexibility but adds configuration format, migration, management API, and operator-facing validation surface before a demonstrated scale requirement exists.
3. **Rely on the API request-body cap.** This is insufficient because CLI and direct store callers bypass the HTTP limit, and it does not cap accumulated networks.

## Limits

- Active or pending-removal network records per controller: 1,024.
- Subnets per network: 256, keeping pairwise overlap validation bounded.
- Same-network policy rules per network: 1,024.
- Peering policy rules per network: 1,024.
- Combined gateway ingress and egress rules per network: 1,024.
- Port selectors on any one policy or egress rule: 1,024.
- Existing endpoints per network: 1,024.

Each limit is inclusive: exactly the limit is accepted; the next item is rejected. Replacing an active network does not consume another network slot. A new network is counted and written under the existing immediate SQLite transaction. Pending network removals retain cleanup state and consume one slot until acknowledged.

Audit history is separately capped at 10,000 events and authority grants at 256 per assignment. Authority snapshots are pruned after publication or grant pruning when no longer current and not referenced by a retained grant or latest status. Acknowledgment-dependent endpoint and network tombstones remain until safe cleanup. Total SQLite file size and serialized config byte size are not bounded by these collection limits.

## Error behavior

Shared config validation returns a typed resource-limit error with a stable resource name and limit. The controller maps it to HTTP 422 with `resource_limit_exceeded`. A full controller network collection rejects a new network with HTTP 409 and the same error code. The request must leave config, revision, and related desired state unchanged on rejection.

## Constraints

- Keep Apache-2.0 licensing and existing Rust workspace compatibility.
- Do not add dependencies.
- Keep `design.md` as the target architecture and update `docs/IMPLEMENTATION_STATUS.md` with verified limits and remaining caps.
- Limits cover active and pending-removal network records and each network's declared config arrays. Existing bounded audit/grant retention and snapshot pruning are documented separately; total database size remains out of scope.
