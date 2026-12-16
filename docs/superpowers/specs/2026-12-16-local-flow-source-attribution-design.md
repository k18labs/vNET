# Local Flow Source Attribution Design

**Status:** Implementation selected as the next policy decision audit slice
**Date:** 2026-12-16

## Goal

Attribute eligible new-flow allow and deny audit decisions to the local endpoint that originated the packet, even when the policy names only subnets. Keep the endpoint identity in the installed NFLOG rule so queued packets are never mapped against a newer inventory.

## Scope

- Applies only to local subnet-to-subnet policies with neither `source_endpoint_id` nor `destination_endpoint_id` selected.
- Applies only when the packet enters through the router interface belonging to a current locally attached Namespace or Docker endpoint and its source IP exactly matches that endpoint's current address.
- The endpoint must be present, with the same opaque ID, address, network and source subnet, in both the local endpoint inventory and the validated policy endpoint inventory.
- Existing explicit one-sided endpoint-selector attribution retains precedence. Two-sided selectors, remote-only endpoints, VM TAP endpoints, unmatched addresses, ambiguous mappings, terminal default-deny, and sampled reply-deny remain unknown.
- IPv4 and IPv6 are supported. Endpoint names, addresses, ports, interface names/indexes and packet tuples must not enter NFLOG prefixes or stored/exported audit events.

## Design

Compile attribution into mutually exclusive, zero-snaplen NFLOG observers immediately before each unchanged new-flow allow/deny verdict. For each eligible local endpoint, emit a v2 observer matching the original policy selector plus exact router ingress interface and source address. Emit v1 fallback observers for each eligible ingress interface with a different source address, then one final v1 observer excluding all eligible ingress interfaces. All observers retain the same opaque policy ID, decision and generation. Bound expansion to 64 attributed endpoints per policy and 4,096 observers across the router. If a policy expansion would exceed a bound, use one unknown v1 observer for that policy. If mandatory baseline capture observers alone exceed the router limit, the generation is not eligible for optional capture: capture-only updates clear prior observers and report an explicit capture error, while combined reconciliation installs the enforcement rules without capture and still succeeds.

Endpoint mapping is compiled from the exact local and policy inventories used for the applied ruleset. Duplicate IDs, duplicate addresses, duplicate router-interface names, invalid identities, cross-network/subnet/family mismatches, VM TAPs, and remote-only endpoints cannot be attributed. A replacement changes the applied generation and observer rules; stale queued NFLOG messages retain their prior generation and are cleared to unknown by the collector.

The observer parser, readiness check, and atomic edit planner must validate observer groups against their enforcement anchor and exact expected selectors. Observers remain excluded from the enforcement fingerprint. No verdict, counter, priority, sampled reply-deny rule, or enforcement selector changes.

## Acceptance

- Unit tests cover IPv4/IPv6 mappings, exact interface and source address, inventory agreement, duplicates and invalid identities, unattached/remote-only/VM TAP exclusion, bounded fallback, and observer group ordering/cleanup.
- Collector tests prove a queued v2 record from an old generation becomes unknown after same-address endpoint replacement.
- Privileged integration records endpoint IDs for eligible local subnet-scoped allow and deny events; preserves unknown attribution for unknown source addresses and remote-only source addresses; verifies packet verdicts and event privacy are unchanged.
- Existing local/helper/remote audit integration and workspace CI pass.

