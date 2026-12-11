# Endpoint-Specific Local Policy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let local and remote-authority routers narrow same-network source and destination subnet scopes to stable endpoint IDs, with no permission transfer to a replacement endpoint.

**Architecture:** Keep the existing `PolicySpec.source` and `.destination` subnet fields and add optional endpoint IDs for each side. Local dataplane compilation resolves IDs against active endpoint records; remote authority snapshots carry a separate network-wide policy endpoint inventory while retaining node-scoped link assignments. Reconciliation verifies subnet membership and uses current addresses in the atomic nftables policy rebuild. An absent endpoint ID compiles no matching rule, so deletion withdraws its permission safely.

**Tech Stack:** Rust, Serde/TOML, SQLite-backed endpoint identities, nftables, privileged Linux integration harness.

**Spec:** [2026-12-11-endpoint-policy-selectors-design.md](../specs/2026-12-11-endpoint-policy-selectors-design.md)

## Global Constraints

- Preserve existing subnet-only configuration and serialization behavior.
- `DESIGN.md` §11.1 requires matching network identity, endpoint or subnet, direction, protocol, and port.
- Explicit deny remains higher priority than allow, and default policy remains deny.
- Address selection must come from persisted active endpoint records, never from policy input.
- Remote routers must receive active endpoint identity/address metadata for policy evaluation without configuring links for endpoints assigned to another node.
- Endpoint deletion/recreation must not transfer an old endpoint-ID rule to the replacement.
- Remote `PeeringPolicySpec` endpoint selectors are explicitly outside this plan.

## Review Focus

- Unknown IDs must not broaden to the containing subnet; test no matching traffic/rule.
- Endpoint/subnet mismatch must abort reconciliation before forwarding resumes; test both source and destination mismatch.
- Address changes must replace the old match; test current address accepted and prior address denied.
- Same-name endpoint recreation with a new ID must not inherit an old rule; test replacement identity.
- IPv4 and IPv6 rules must retain deny precedence and stateful reply behavior; exercise both families.

---

### Task 1: Add backward-compatible endpoint selectors and config validation

**Files:**
- Modify: `crates/core/src/lib.rs`
- Test: `crates/core/src/lib.rs` unit tests

**Interfaces:**
- `PolicySpec` gains `#[serde(default, skip_serializing_if = "Option::is_none")] pub source_endpoint_id: Option<String>` and equivalent `destination_endpoint_id`.
- `NetworkConfig` validation checks selector IDs are nonempty, bounded, and contain no control characters; actual endpoint existence and subnet membership are checked by dataplane at reconcile time.

- [x] **Step 1: Write failing tests** for legacy TOML round-trip, selector round-trip, omitted selector defaults, and malformed selectors.
- [x] **Step 2: Run focused tests** and confirm the new selector fields fail as expected before implementation.
- [x] **Step 3: Add optional selector fields and validation** without changing existing required subnet selectors.
- [x] **Step 4: Re-run core config tests** and inspect serialized legacy output for compatibility.
- [x] **Step 5: Commit core model change** (`61e66e4`).

### Task 2: Resolve endpoint IDs to current addresses in local nftables policy

**Files:**
- Modify: `crates/dataplane/src/lib.rs`
- Test: `crates/dataplane/src/lib.rs` unit tests

**Interfaces:**
- `append_policy_rules` receives the active `&[Endpoint]` alongside config.
- A present endpoint selector resolves only an endpoint with exact ID, local network, and declared subnet.
- No endpoint for a configured ID emits no policy rule. A matching ID in another subnet returns `DataplaneError` before firewall installation.

- [x] **Step 1: Write failing tests** for source and destination host selectors, unknown IDs, and subnet mismatch.
- [x] **Step 2: Run focused tests** and confirm the current CIDR-wide rule ignores selectors.
- [x] **Step 3: Compile selected endpoint addresses** into family-specific nftables source/destination matches; preserve subnet CIDRs on unselected sides.
- [x] **Step 4: Verify generated rules** for IPv4/IPv6, allow/deny, established/reply handling, and no rule for missing endpoint IDs.
- [x] **Step 5: Commit dataplane change** with the remote inventory support after final acceptance and review.

### Task 3: Carry policy endpoint inventory in remote authority snapshots

**Files:**
- Modify: `crates/api/src/authority.rs`
- Modify: `crates/agent/src/remote.rs`
- Modify: `crates/agent/src/authority.rs`
- Modify: `crates/dataplane/src/lib.rs`
- Modify: `crates/dataplane/src/authority.rs`
- Test: API authority publication, agent snapshot parsing/application, and dataplane remote writer tests

**Interfaces:**
- Present snapshot payload gains `policyEndpoints: Endpoint[]`, containing every active endpoint in the network. `endpoints` remains scoped to local node assignment. The agent accepts missing `policyEndpoints` as `endpoints` for older schema-1 controllers.
- Add `reconcile_with_policy_endpoints(config, local_endpoints, policy_endpoints, removed, peers)` to local and remote writer APIs; existing methods delegate with `policy_endpoints = local_endpoints`.
- Remote policy inventory is validated for network/subnet identity and duplicate IDs before firewall generation.

- [x] **Step 1: Write failing tests** for publication of endpoints assigned to different nodes and for the agent passing inventory into its policy writer.
- [x] **Step 2: Run focused API/agent tests** and confirm policy inventory is absent or discarded.
- [x] **Step 3: Add network-wide inventory projection and separate local-link versus policy endpoint parameters.**
- [x] **Step 4: Run focused API, agent and dataplane suites, including Linux privileged same-network cross-host policy acceptance.**
- [x] **Step 5: Commit remote inventory support** with the dataplane changes after final acceptance and review.

### Task 4: Verify lifecycle behavior and document configuration

**Files:**
- Modify: `tests/integration/privileged.sh` or a focused existing policy integration script
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Modify: `README.md` policy example and `docs/API.md` if policy fields are enumerated there

**Interfaces:**
- Use existing CLI/controller endpoint creation and policy application paths; no separate endpoint-selector runtime is introduced.
- Document endpoint IDs as the selectors and clarify that new endpoint incarnations require explicit policy updates.

- [x] **Step 1: Add failing privileged acceptance** for IPv4 and IPv6 endpoint allow/deny, current-address drift, endpoint deletion, and same-name replacement with a new ID.
- [x] **Step 2: Run the focused acceptance** and confirm selectors distinguish endpoint identity and stale addresses.
- [x] **Step 3: Fix integration issues** while retaining transactional firewall rebuild and deny-before-allow ordering.
- [x] **Step 4: Run focused Rust and privileged policy acceptance**, then workspace CI checks (`cargo fmt --all -- --check`, clippy with `-D warnings`, and `cargo test --locked --workspace` in Linux Docker).
- [x] **Step 5: Update design implementation status** with exact verified scope. Commit and push the completed work after review.
