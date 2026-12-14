# Policy Decision Audit Implementation Plan

## Task 1: Event identity and local decision store

- Define stable opaque policy IDs and a versioned `PolicyDecisionEvent` without packet tuple fields.
- Add a separate local decision store with bounded rows/age, newest-first pagination, and collector health/drop counters.
- Add tests for schema migration, retention, privacy fields, and pagination.

## Task 2: Dataplane decision tagging and NFLOG rules

- Publish the locally applied revision and enforcement fingerprint with each ruleset generation.
- Add optional NFLOG rules before new-flow allow/deny verdicts and a terminal default-deny rule.
- Preserve atomic nftables replacement, existing counters, and existing verdict order when collection is disabled.
- Add rule-generation tests for local and peering policies, IPv4, IPv6, and default deny.

## Task 3: Bounded Linux collector

- Subscribe to the configured NFLOG group and parse a strict allowlist of netlink attributes.
- Enforce bounded receive buffer, queue, batch, rate limits, and suppressed-event counters.
- Drop packet payload and raw tuple fields before event construction.
- Verify collector failure and storage saturation cannot alter firewall verdicts.

## Task 4: Runtime integration and local reads

- Integrate the collector with local helper and remote agent dataplane lifecycles.
- Keep event capture disabled unless explicitly enabled in trusted host configuration.
- Add local CLI pagination and health/status output; preserve lifecycle `/v1/audit` unchanged.

## Task 5: Optional remote export and acceptance

- Add separately configured, authenticated, bounded batch export; default it off.
- Add privileged acceptance for decisions, attribution, privacy, rate limits, retention, collector restart/outage, and IPv4/IPv6 behavior.
- Run the full CI matrix and update `docs/IMPLEMENTATION_STATUS.md` with measured scope and remaining gaps.
