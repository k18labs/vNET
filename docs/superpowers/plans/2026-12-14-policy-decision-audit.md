# Policy Decision Audit Implementation Plan

## Current implementation status

The bounded local store, local paginated CLI reads, NFLOG parser and collector, and opt-in local Linux agent lifecycle are implemented. NFLOG setup completes before capture rules are enabled; orderly shutdown removes capture rules before stopping collectors. IPv4 and IPv6 ingress anti-spoof drops now emit zero-snaplen NFLOG records tagged `anti_spoof`, parsed as ingress denies; parser and generated-rule unit tests pass, and privileged Debian 13 Docker acceptance on WSL2 Linux 6.18.58.1 (iproute2 6.15.0, nftables 1.1.3) verifies the IPv4 and IPv6 NFLOG records reach SQLite without retaining the spoofed source address. Endpoint-specific ingress anti-spoof events carry the installed endpoint incarnation ID in a bounded versioned prefix, and receive known attribution only for the verified current generation. Ordinary allow, deny and sampled reply-deny events now carry exact attribution when one policy side selects a uniquely resolved endpoint in the installed inventory; unscoped, two-sided, duplicate, missing, and stale-generation cases remain unknown. Explicit reply-deny rules now emit zero-snaplen NFLOG events before dropping packets, with an in-kernel limit of 10 events/second and a burst of 50 per rule; unit coverage includes IPv4/IPv6 selectors and privileged Debian 13 Docker acceptance verifies an established IPv4 flow is denied and recorded after policy revocation. The same-kernel remote-agent integration verifies live IPv4 allow and deny NFLOG events on node B against the acknowledged revision and enforcement fingerprint, with no endpoint or packet-tuple fields, including deny enforcement after agent restart. It also verifies the opt-in remote exporter delivers privacy-limited allow and deny events to the controller over mTLS. Helper capture is opt-in via `VNET_HELPER_DECISION_AUDIT_DB` or `--decision-audit-db`, with `VNET_HELPER_DECISION_AUDIT_GROUP` or `--decision-audit-group` selecting the NFLOG group (default 16). Helper acceptance verifies live policy allow/deny events against the applied revision and fingerprint without endpoint or packet-tuple data. SIGTERM and SIGINT now drain active helper requests, restore the desired local policy without capture, and stop each collector; privileged acceptance verifies capture rules disappear on shutdown and return after restart plus reconciliation. Remote export has a separate `VNET_DECISION_AUDIT_EXPORT` opt-in for remote agents, bounded acknowledged batches over the existing mTLS identity, persistent local cursors, and certificate-scoped controller storage with idempotent retries and capped retention. API tests cover authorization, scope validation, retry idempotence, and batch bounds. Broader ordinary-flow interface/address attribution and physical multi-host acceptance remain open.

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
- [x] Verify collector failure and storage saturation cannot alter firewall verdicts.
- [x] Add privileged production-path pressure acceptance: hold SQLite's writer lock while flooding real NFLOG events, confirm allowed/denied traffic and policy reconciliation continue, then verify the bounded 4,096-item queue drains and dropped/suppressed health recovers after release.

## Task 4: Runtime integration and local reads

- [x] Integrate the collector with local helper and remote agent dataplane lifecycles; helper capture remains opt-in and graceful shutdown removes capture rules before stopping collectors.
- Keep event capture disabled unless explicitly enabled in trusted host configuration.
- Add local CLI pagination and health/status output; preserve lifecycle `/v1/audit` unchanged.

## Task 5: Optional remote export and acceptance

- [x] Add separately configured, authenticated, bounded batch export; default it off. The sender persists acknowledgment cursors and the mTLS receiver binds storage to the certificate's node/network identity.
- [x] Add privileged acceptance for live remote decision export, applied revision, and privacy assertions; local acceptance covers rate limits, retention, collector restart/outage, and IPv4/IPv6 behavior.
- [x] Run `tests/integration/decision_audit_pressure.py` in CI and in privileged WSL2/Docker. The independent local run held SQLite for 61.1 seconds, recovered a 4,097-event backlog (queue plus one in-flight event), recorded 2,185 drops and 68,784 suppressions, kept allowed/denied probes and reconciliation live, then persisted a fresh allow event after release.
- [x] Run the full CI matrix and update `docs/IMPLEMENTATION_STATUS.md` with measured scope and remaining gaps.
