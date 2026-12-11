# Identity audit details plan

## Goal

Make durable management audit rows identify identity and membership operations and their validated subjects, while keeping secret values and credential material out of audit storage.

## Scope

- Enrich existing authenticated HTTP mutation audit events; do not create a second audit table or change pagination/retention.
- Cover enrollment issuance and consumption, membership key rotation, endpoint update, membership revocation, agent credential provision/replacement/revocation, and agent endpoint assignment.
- Store bounded typed operation plus validated network and identity subject. Preserve request ID, actor fingerprint, method, path and HTTP result.
- Never store enrollment tokens, tunnel public/private keys, expected/new key values, agent certificate fingerprints, request bodies, endpoint addresses, or endpoint ID lists. Preserve the existing SHA-256 bearer-token fingerprint used to identify the API actor.
- Preserve Apache-2.0, existing API response shapes and non-identity audit events.

## Acceptance

- Each identity write records its semantic action and safe subject before its side effect; final audit event still records completion time and response status.
- Failed identity writes retain the existing generic path/status event without persisting unvalidated request fields.
- Existing audit schema migrates without losing rows or ID watermarks; old and non-identity events deserialize with absent identity fields.
- Tests prove operation/subject coverage and verify secret/key/agent-certificate fingerprint inputs never appear in audit output or persisted fields.
- Formatting, Clippy and workspace tests pass, followed by all hosted PR checks.

## Steps

1. Confirm how API mutation audit middleware passes its event ID to identity handlers without buffering request bodies.
2. Add an optional bounded identity context to audit rows with a migration preserving existing events.
3. Set the context from validated identity handler data before each mutation and add API/store regression tests.
4. Update API/status documentation and run local verification. Parent task handles commit/push and hosted checks.

## Current status

- [x] Middleware passes its durable audit event ID to handlers through a typed request extension; request bodies are not buffered.
- [x] Existing audit rows now have optional identity operation, network and identity fields. Current schemas migrate through nullable `ALTER TABLE` columns; legacy schema migration creates the expanded table while preserving IDs and the AUTOINCREMENT watermark.
- [x] Identity write handlers add safe context, including the two-step enrollment consume path. API lifecycle coverage checks issue, consume, rotation and endpoint update metadata and excludes enrollment token, tunnel keys and endpoint address.
- [x] API and implementation status documentation updated.
- [x] Targeted controller and API tests pass; workspace Clippy and formatting pass.
- [x] Independent review found no blocking migration or secret-exclusion issue. Fixed its minor audit-accuracy note: omitted-network key/endpoint changes record a network only when exactly one membership is known; the two-membership regression passes.
- [ ] Full workspace test result is not clean in WSL: 2 existing helper run tests fail with `ENOTDIR` while operating on `/mnt/c` paths, and one unrelated test is ignored. Initial full test attempt also exhausted `/tmp`; retry with debug info/incremental disabled completed but hit those two environment-specific failures.
- [ ] Parent task handles local commit, push, and hosted PR checks.

## Known limits

- This does not add per-packet decision logging, local CLI identity mutation auditing, or tamper-evident/WORM storage.
- Identity state and controller audit rows live in separate SQLite stores; the audit is a durable record of the authenticated operation intent and HTTP result, not a cross-database atomic commit.
