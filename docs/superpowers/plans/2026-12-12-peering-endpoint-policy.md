# Peering Endpoint Policy Selectors Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add persistent endpoint-ID selectors to bilateral peering policies and enforce them across remote-agent snapshots.

**Architecture:** Keep required network/subnet scopes and add optional endpoint IDs. The controller publishes only endpoint ID, subnet, and address for each active endpoint in a directly peered network. Both remote routers validate policy/snapshot identity and compile an address-specific rule inside the required subnet; snapshot changes continue through the existing closed-gate and conntrack-flush path.

**Tech Stack:** Rust workspace, serde JSON/TOML, SQLite controller store, nftables, Linux namespace integration tests, shell QEMU/agent acceptance.

**Spec:** [Peering Endpoint Policy Selectors](../specs/2026-12-12-peering-endpoint-policy-design.md)

## Global Constraints

- Preserve old subnet-only config behavior and serialized shape when optional endpoint IDs are absent.
- Snapshot endpoint records contain only ID, subnet, and IP address; never include endpoint name, MAC, domain UUID, or attachment metadata.
- Remote peer records are policy inputs only and must never create local endpoint interfaces.
- Unknown, absent, stale, malformed, duplicate, or subnet-mismatched endpoint selectors must not broaden an allow.
- A changed remote policy/inventory is reconciled with the existing lease gate closed and conntrack flushed before rearming.

## Review Focus

- A same-name endpoint recreation has a new ID and never inherits a peering allow.
- One-sided rules with different endpoint IDs do not accidentally pair into an allow.
- Remote endpoint ID/address/subnet inventory is validated before any firewall mutation.
- Endpoint address changes replace the old IP selector on both routers.
- Endpoint deletion revokes active established traffic after both agent acknowledgments.

## File Map

- `crates/core/src/lib.rs`: optional peering selector fields, peer endpoint view type, ID-shape validation and config round-trip tests.
- `crates/controller/src/lib.rs`: validate configured endpoint IDs against local or peer controller records on network and endpoint mutations; controller tests.
- `crates/api/src/authority.rs`: add minimal direct-peer endpoint inventory to the authoritative snapshot; snapshot privacy/shape tests.
- `crates/agent/src/remote.rs`: deserialize and validate peer endpoint inventory, then pass it through `DirectPeer`; parser tests.
- `crates/agent/src/authority.rs`: construct `PeeringNetworkSpec` with validated peer endpoints.
- `crates/dataplane/src/lib.rs`: pair bilateral endpoint-aware selectors, resolve current endpoint addresses, compile IPv4/IPv6 nft rules, and unit tests.
- `crates/dataplane/tests/remote_peering.rs` and `tests/integration/remote_peering.sh`: privileged packet/revocation acceptance.
- `docs/IMPLEMENTATION_STATUS.md`: update peering selector coverage after verification.

## Interfaces

- `PeeringPolicySpec` adds `source_endpoint_id: Option<String>` and `destination_endpoint_id: Option<String>` with serde default and omission when absent.
- `PeeringEndpointSpec { id: String, subnet: String, address: IpAddr }` is the only endpoint type exposed in peer policy inventory.
- `PeeringNetworkSpec` adds `endpoints: Vec<PeeringEndpointSpec>`.
- `DirectPeer` adds `endpoints: Vec<PeeringEndpointSpec>` and receives it from API snapshot field `endpoints`.

### Task 1: Core Selector Schema and Validation

**Files:** `crates/core/src/lib.rs`, tests in the same module.

- [x] Add optional source/destination endpoint IDs to `PeeringPolicySpec` with serde defaults and omission when `None`.
- [x] Add `PeeringEndpointSpec` with ID, subnet, and `IpAddr`; add endpoint inventory to `PeeringNetworkSpec`.
- [x] Add unit tests proving old serialized policies omit new fields, new fields round-trip, and malformed endpoint IDs are rejected by config validation.
- [x] Run `cargo test -p vnet-core` and confirm all core tests pass.

### Task 2: Controller Referential Validation

**Files:** `crates/controller/src/lib.rs`, relevant mutation methods and tests.

- [x] Add tests for selectors referencing a missing endpoint and wrong subnet, including local and remote endpoint IDs.
- [x] Validate source/destination selectors against endpoint records in the named local or peer network before committing network config updates and peering approval.
- [x] Endpoint records cannot be moved or address-edited in place; deletion withdraws the ID and replacement allocation uses a new ID.
- [x] Run controller unit tests, including the new reference cases.

### Task 3: Minimal Peer Endpoint Snapshot

**Files:** `crates/api/src/authority.rs`, `crates/agent/src/remote.rs`, `crates/agent/src/authority.rs`.

- [x] Add snapshot tests asserting each direct peer has only `id`, `subnet`, and `address` endpoint fields and excludes name/MAC/domain UUID/attachment.
- [x] Add parser tests rejecting duplicate IDs, malformed IDs, invalid addresses, and endpoint subnet names absent from the accompanying peer subnet list.
- [x] Populate direct peer inventories from `Store::endpoints(Some(peer))`, mapping to `PeeringEndpointSpec`; keep topology limited to active direct peers.
- [x] Thread the validated inventory through `DirectPeer` into `PeeringNetworkSpec`.
- [x] Run `cargo test -p vnet-api -p vnet-agent`.

### Task 4: Endpoint-Scoped Firewall Compilation

**Files:** `crates/dataplane/src/lib.rs`, policy tests.

- [x] Add unit tests for symmetric endpoint-ID selector pairing, address-specific IPv4/IPv6 rules, missing inventory yielding no allow, and selector mismatch denial.
- [x] Include both endpoint IDs in bilateral selector equality and deduplication keys.
- [x] Resolve IDs from local `policy_endpoints` or peer `PeeringEndpointSpec`; require resolved endpoint subnet to equal the configured subnet and address family to match the other side.
- [x] Compile address selectors under the existing required subnet CIDRs; scope conntrack original tuples to endpoint IPs and preserve deny precedence/packet-port handling.
- [x] Run focused dataplane policy tests and workspace Clippy with warnings denied.

### Task 5: Privileged Peering Revocation Acceptance

**Files:** `crates/dataplane/tests/remote_peering.rs`, `tests/integration/remote_peering.sh`, CI job if it needs new invocation parameters.

- [x] Add test policy fixtures selecting one endpoint on each network; assert selected IPv4 traffic passes and same-subnet unselected source and destination hosts are denied.
- [x] Delete a selected endpoint, let another endpoint hold its freed address, and recreate the same name at a new address; verify the old address is denied and the new address is allowed after both agents acknowledge. Direct-peer snapshots add assigned endpoint `/32` or `/128` prefixes to that node's WireGuard allowed-prefix set.
- [x] Delete and recreate selected endpoints with the same names and preserved addresses; verify each receives a new ID and remains denied until both policies select the new IDs.
- [x] Maintain an established TCP flow during source-selector removal and verify both agents acknowledge removal, post-ack traffic stops, and conntrack state clears on both routers.
- [x] Run focused WSL Linux acceptance; retain existing subnet-wide peering cases.
- [x] Fix endpoint mutation publication across both directly peered networks and compact endpoint tombstones only after every assigned agent acknowledges the removal snapshot.
- [x] Treat a handshaken WireGuard endpoint learned through roaming as applied while still requiring exact peer keys, allowed prefixes, keepalive, and routes.

### Task 6: Full Verification and Documentation

**Files:** `docs/IMPLEMENTATION_STATUS.md`.

- [x] Run `cargo fmt --all -- --check`, workspace Clippy with warnings denied, `cargo test --workspace`, and `tests/integration/remote_peering.sh`.
- [x] Document accepted selector behavior and remaining physical-host limitations based on results.
- [x] Commit the verified implementation as `18042bb` and push the active feature branch; GitHub push run `48936232713` and draft PR #1 run `48936236263` both passed all CI jobs.

## Completion Audit

- Spec backward compatibility maps to Task 1.
- Controller reference validity and transactional endpoint changes map to Task 2.
- Snapshot minimization, malformed inventory rejection, and no link creation map to Task 3.
- Bilateral equality, missing selectors, family handling, and atomic firewall replacement map to Task 4.
- IPv4/IPv6 traffic, address drift, name reuse, deny/mismatch behavior, and established-flow revocation map to Task 5.
- Workspace CI and status evidence map to Task 6.
