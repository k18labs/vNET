# Local Flow Source Attribution Plan

**Goal:** Attribute policy decision events to exact current local workload identities when local subnet-scoped policies omit endpoint selectors.

**Spec:** `docs/superpowers/specs/2026-12-16-local-flow-source-attribution-design.md`

## Global constraints

- Keep Apache-2.0.
- Never store/export packet tuples, raw IPs, ports, names, or interface identifiers.
- Keep enforcement selectors, counters, priorities, verdicts and behavior unchanged.
- Only compiled current-generation identity mappings can attribute an event; unknown, ambiguous, stale and remote-only events remain unknown.
- Keep decision capture opt-in and preserve zero-snaplen NFLOG.

## Task 1: Compile bounded local source attribution observers

**Files:** `crates/dataplane/src/lib.rs`, `crates/dataplane/src/capture.rs`, `crates/decision-audit/src/collector.rs`, focused tests.

- Build a deterministic mapping only from matching locally attached Namespace/Docker endpoints present in both the local and validated policy inventories.
- Add mutually exclusive v2 source observers and v1 unknown fallbacks for local subnet-scoped new-flow allow/deny rules.
- Bound expansion to 64 attributed endpoints per policy and 4,096 observers across the router; on policy overflow retain the single existing unattributed observer for that policy.
- If mandatory baseline observers alone exceed 4,096, disable optional capture for that generation. Capture-only updates clear prior observers and return an explicit capture error; combined reconciliation installs enforcement without capture and succeeds.
- Extend observer group validation, readiness and atomic update/removal to verify exact groups against each enforcement anchor.
- Keep peering, VM TAP, terminal default-deny, reply-deny and explicit selector behavior unchanged.
- Test IPv4/IPv6 mappings, exact interface/source matching, inventory agreement, duplicate IDs/addresses/interfaces, invalid IDs, unattached/remote-only/VM TAP exclusion, and bounded fallback.
- Test router baseline at 4,097 observers with and without eligible subnet policies; capture must stay unavailable while enforcement remains usable.
- Test malformed/incomplete groups, group ordering and exact cleanup; verify old-generation records lose endpoint identity after same-address replacement.
- Verify observer insertion, idempotence, repair, rollback and removal preserve live packet verdicts and enforcement fingerprints.

## Task 2: Privileged acceptance and implementation status

**Files:** `tests/integration/decision_audit.sh`, `tests/integration/privileged_helper.sh`, `tests/integration/remote_agents.sh`, `docs/superpowers/specs/2026-12-14-policy-decision-audit-design.md`, `docs/IMPLEMENTATION_STATUS.md`.

- Update eligible local subnet-source expectations to require the exact current endpoint ID.
- Keep unmatched source and remote-agent source decisions unknown.
- Verify the endpoint replacement case leaves queued old-generation identities unattributed.
- Update the audit design and status with the narrow scope and measured limits.
- Run focused unit tests, `decision_audit.sh`, `privileged_helper.sh`, and `remote_agents.sh`, formatting, Clippy and workspace tests; then push and verify PR CI/CodeQL.

