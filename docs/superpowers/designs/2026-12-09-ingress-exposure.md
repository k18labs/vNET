# vNET Ingress Exposure Design

## Goal

Allow an operator to publish one named TCP or UDP port from a network endpoint through that network's already-provisioned Linux gateway. Exposure is explicit, revisioned, policy-backed by the exposure itself, and removed by reconciliation when its configuration is removed.

## Approaches

1. **Extend `GatewaySpec` and the existing network configuration path (chosen).** Store exposure rules beside egress rules, reconcile them with the existing atomic nftables table replacement, and expose add/remove/list commands that update the network through its current revisioned store. This reuses gateway attestation and API/SDK `NetworkConfig` support.
2. **Create a separate exposure database and API resource.** This makes each exposure independently addressable but introduces another desired-state store and synchronization path beside the existing network revision. It is unnecessary for the first ingress implementation.
3. **Run a userspace port proxy.** This avoids DNAT but creates per-flow processes/sockets, a new privileged listener, and different routing behavior from the kernel-forwarded dataplane. It does not fit the existing architecture.

## Decisions

- Each rule names an endpoint, external address, protocol, external port, and target port.
- The external address must be a unicast address assigned to the configured uplink in the router namespace. Binding to every address is never implicit.
- The external bind address must use the same IP family as the network CIDR and target endpoint. Cross-family translation is not part of this feature.
- The network's existing single `GatewaySpec` is the unambiguous gateway. The network configuration API already uses `If-Match` revisions; ingress is stored and updated through that same resource.
- Ingress must identify the node that owns the gateway uplink. Authority snapshots keep network policy global but only project gateway configuration to that node. The first implementation requires each exposed endpoint to be assigned to the gateway node; forwarding to endpoints on other nodes needs routed overlay support and is deferred.
- Only TCP and UDP are exposed. An explicit rule authorizes the selected external tuple to the named endpoint and target port. Existing deny-before-allow ordering for network policies remains unchanged.
- DNAT and forwarding rules are compiled into the existing `inet vnet` nftables table. The forward allow requires a conntrack DNAT status and the exact translated endpoint tuple. Return packets are accepted only for the matching conntrack flow. The target endpoint receives a family-specific default route through its router so replies can reach external clients; firewall policy still blocks unrelated new outbound flows. No source NAT is added for ingress, and no TLS termination is performed.
- An exposure whose endpoint is currently absent installs no translation and makes gateway readiness false; reconciliation can still complete for unrelated endpoints. If that named endpoint later returns, the desired exposure applies to it.
- Removing or changing an exposure atomically replaces the rules through the existing guarded reconciliation path.

## Acceptance

- Invalid protocols, duplicate external tuples, non-unicast addresses, disabled gateways, and invalid endpoint names are rejected before persistence.
- Reconciliation rejects an external address that is not assigned to the gateway uplink.
- Only the gateway node reconciles gateway rules; other authorized nodes continue applying network policy without waiting on gateway readiness.
- Ingress creation rejects a target endpoint that is not assigned to the gateway node.
- TCP and UDP IPv4 and IPv6 requests reach only the named endpoint and target port; the original external port is translated as configured.
- Unpublished ports remain denied; deny-before-allow ordering for existing network policy rules remains unchanged.
- Removing an exposure or endpoint removes its translation and forward authorization. Reapplying an unchanged revision repairs missing or extra gateway rules.
- API reads and revisioned writes carry the ingress rules through `NetworkConfig`; CLI add/remove/list uses the same stored config and optimistic revision check.
- The integration test checks host forwarding and firewall state remain unchanged.

## Limits

This initial slice supports one explicitly assigned uplink address per rule. It does not allocate public addresses, create uplinks, terminate TLS, implement load balancing, or add source-CIDR ACLs. Operators must provision routing to the uplink address and return traffic through the router namespace.
