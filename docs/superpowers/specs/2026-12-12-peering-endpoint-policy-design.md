# Peering Endpoint Policy Selectors

## Intent

Allow bilateral cross-network policies to narrow either side from a subnet to a persistent endpoint identity. This closes the gap between same-network policy selectors and directly peered network policy while retaining existing subnet-wide rules.

## Approaches

1. **Optional endpoint IDs on existing subnet selectors (selected).** Add optional source and destination endpoint IDs. Keep each network and subnet field as the required scope. This is backward compatible and follows the existing `PolicySpec` pattern.
2. **Replace subnet fields with a tagged selector.** This is more extensible, but changes the serialized shape and needs a broader API/config migration.

## Data and policy behavior

- `PeeringPolicySpec` gains optional `source_endpoint_id` and `destination_endpoint_id`, each a 32-character hexadecimal endpoint ID. The existing `source_network`, `source_subnet`, `destination_network`, and `destination_subnet` remain required.
- An ID narrows the endpoint in its corresponding named network and subnet. An ID unknown to that network, absent from its active endpoint inventory, or outside the named subnet matches no traffic. A known ID assigned to a different subnet is rejected during controller validation when the policy or endpoint inventory changes.
- Both networks must publish an identical selector, protocol, port list, and action for an allow. Any matching deny from either network blocks the flow. A selector mismatch does not pair an allow.
- The controller includes a minimal active endpoint inventory for each direct peer in agent snapshots: endpoint ID, subnet name, and IP address. It omits name, MAC address, domain UUID, and attachment metadata. Remote entries are policy inputs only; no remote link or namespace is created.
- When an endpoint is removed, its identity disappears from the snapshot. Recreating the same endpoint name creates a new ID and does not inherit the old authorization. Existing authority reconciliation closes its lease gate and flushes conntrack before applying changed policy, preserving established-flow revocation semantics.
- Old configurations without selector fields continue to deserialize and serialize with the same effective subnet-wide behavior.

## Validation and failure handling

- Validate ID shape and uniqueness in core config validation.
- Validate local IDs against local controller endpoint records and peer IDs against the peer network records before accepting affected config or endpoint changes.
- Validate each peer snapshot for unique endpoint IDs, valid addresses, and endpoint subnet membership before firewall mutation.
- Missing inventory entries produce no allow rule. Malformed or contradictory inventory rejects the snapshot and keeps the remote lease gate closed.
- Build endpoint-scoped nftables selectors using the inventory's current address while retaining subnet CIDRs as required outer scope. IPv4 and IPv6 families must match.
- Preserve directional bilateral allow, deny precedence, protocol/port behavior, and atomic firewall replacement.

## Acceptance

- Legacy subnet-only config round-trips unchanged; optional IDs round-trip through config and API serialization.
- Invalid ID shape, duplicate IDs, wrong-network or wrong-subnet references, and malformed peer inventory fail closed.
- Local/remote endpoint selectors compile to current address constraints inside the configured subnet for IPv4 and IPv6.
- Privileged two-network acceptance covers endpoint-to-endpoint allow, unselected endpoint denial, one-sided selector mismatch denial, deny precedence, address change, removal, same-name recreation, and established TCP revocation after both agent acknowledgments.
- Existing subnet-wide peering acceptance remains green.
- Workspace format, Clippy, unit tests, and GitHub CI pass.

## Non-goals

- Endpoint groups, names, labels, wildcards, or selectors spanning multiple endpoints.
- Sharing remote MAC, VM domain UUID, or attachment metadata.
- Changes to peering approval, route installation, tunnel ownership, or control-plane authorization.
