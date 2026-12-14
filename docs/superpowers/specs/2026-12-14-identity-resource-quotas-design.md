# Identity and Agent Resource Quotas Design

**Status:** Implemented and verified on 2026-12-14
**Date:** 2026-12-14

## Intent

Bound identity enrollment, membership, prefix, credential-history, and remote-agent assignment growth. These rows affect controller storage and the size of authorized peer snapshots. Enforcement must live in the persistence crates so API callers and direct Rust callers receive the same protection.

## Limits

- At most 65,536 distinct identities in one identity store, including revoked identities retained for cleanup.
- At most 1,024 memberships per network, including revoked memberships retained for local key verification and audit-safe cleanup.
- At most 64 prefixes per enrollment token and per membership.
- At most 10,000 pending enrollment tokens in the identity store and 1,024 per network. Expired tokens are deleted transactionally before issuing a new token; enrollment rejects an expired token and deletes it.
- Retain at most the 16 most recent inactive agent-credential fingerprints per membership, plus its active credential. Older inactive fingerprints may be pruned; only an administrator can provision a fingerprint again.
- At most 1,024 remote authority assignments per network, including pending or revoked assignments retained for withdrawal acknowledgment.

All checks are inclusive at the limit and atomic with their corresponding inserts or replacements. Reusing an existing identity/membership or updating an existing authority assignment does not consume another slot. Revocation does not remove membership state needed to validate local key cleanup or publish a remote withdrawal.

## API behavior

Identity-store quota exhaustion returns HTTP 409 with stable error code `resource_limit_exceeded`; messages name the resource and limit. Remote assignment exhaustion returns the same status and code. A rejected write must leave token, node, membership, prefix, credential, assignment, and authority revision state unchanged, except that expired enrollment tokens may be pruned as part of issuing a new token.

## Non-goals

- Total identity database bytes or SQLite file size quotas.
- Changing administrator authorization or rate-limit policy.
- Removing revoked membership tombstones before local key cleanup and remote authority withdrawal are complete.
- Making enrollment tokens reusable or extending their lifetime.

## Acceptance

- Exact-boundary and first-excess behavior is tested for each capped collection.
- New-node, new-membership, enrollment-token, prefix, credential-history, and authority-assignment checks run in immediate SQLite transactions.
- Existing memberships and assignments remain updateable at capacity.
- Revocation still removes authorized peers and closes remote authority while preserving cleanup behavior.
- API tests assert stable HTTP status, error code, and limit/resource message.
- Workspace tests, formatting, Clippy, and CI pass; Apache-2.0 and dependency lockfiles remain unchanged.
