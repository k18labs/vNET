# Endpoint-Specific Local Policy Design

**Status:** Proceeding under the active vNET build authorization
**Date:** 2026-12-11

## Intent

Implement the endpoint-or-subnet policy matching required by `DESIGN.md` §11.1 for policies enforced by a local vNET router. A policy can continue to cover every endpoint in its source and destination subnets, or optionally narrow either side to one stable endpoint identity.

## Approaches

1. **Stable endpoint IDs within existing subnet selectors (selected).** Add optional source and destination endpoint IDs to `PolicySpec`. Existing subnet names remain required and continue to bound each side. Reconciliation resolves IDs against persisted endpoint records and compiles the selected endpoint's current address. An endpoint recreated under the same name gets a new ID and does not inherit the rule. This retains backward compatibility and fits the existing endpoint lifecycle model.
2. **Endpoint names as selectors.** Easier to author, but a same-name replacement silently inherits authorization; this conflicts with persistent endpoint incarnation identity.
3. **Replace subnet strings with a general tagged selector.** More expressive and avoids redundant subnet plus endpoint fields, but changes existing TOML/API structures and requires a larger migration across configuration, SDK and peering payloads.

## Behavior

- `source` and `destination` remain required subnet names.
- Optional `source_endpoint_id` and `destination_endpoint_id` narrow those subnet selectors independently.
- If a selected endpoint is present, it must belong to the configured subnet. Otherwise reconciliation fails closed rather than compiling a broader rule.
- If a selected endpoint is absent, it contributes no matching address and therefore grants no traffic. This permits endpoint deletion without silently transferring its permission to a replacement.
- The nftables rule uses the selected endpoint's current address. Reconciliation after address/identity changes rebuilds the policy table from current records, removing stale matches.
- Remote authority snapshots include the network's current endpoint policy inventory, separate from each node's assigned endpoints. This lets every router enforce endpoint-scoped policies when the selected endpoints live on different nodes without creating links for remote endpoints.
- Subnet-wide policy behavior, deny precedence, connection tracking, and legacy configuration remain unchanged.
- This stage applies to same-network `PolicySpec` on local and remote-authority routers. `PeeringPolicySpec` continues to match subnets because direct-peer snapshots do not currently publish endpoint records. That extension is a separate design/acceptance task.

## Security and failure handling

Unknown endpoint IDs fail closed by producing no matching permission. An endpoint found under another subnet is a configuration error and aborts reconciliation before forwarding is re-enabled. The entire policy table is rebuilt transactionally as today, so stale address rules are not retained after a successful reconcile. No endpoint name, address, or identity is inferred from an untrusted policy field.

## Acceptance

- Old subnet-only TOML parses and serializes as before.
- Optional selectors round-trip through config/API serialization.
- Invalid ID shape, duplicate endpoint identity, and endpoint/subnet mismatch are rejected at the appropriate boundary.
- Generated nftables rules constrain source and destination to the current selected endpoint addresses.
- IPv4 and IPv6 allow and deny behavior passes privileged integration, including address changes, endpoint removal/recreation, and deny precedence.
- Remote agent snapshots carry active endpoint IDs/addresses for policy matching while assigning links only for the node's own endpoints.
- Full Rust workspace checks and CI pass.

## Non-goals

- Endpoint selectors for cross-network peering policies.
- Endpoint groups, labels, or wildcard/tag selectors.
- Changing policy syntax from named subnet scopes.
- A breaking config schema migration.
