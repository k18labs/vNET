# Policy Decision Audit Design

**Status:** Active build goal; local Linux collection path implemented, broader requirements remain
**Date:** 2026-12-14

## Intent

Implement the policy-decision audit control required by `DESIGN.md` §11. vNET currently exposes aggregate nftables counters, while the lifecycle audit records configuration and identity changes. Counters do not identify individual policy decisions, and high-volume packet events must not enter the lifecycle audit table.

## Goals

- Capture policy decisions on each Linux router that enforces them, including local and remote-agent-owned routers.
- Capture new-flow allow and deny decisions, explicit reply-deny decisions where the dataplane can identify them, and terminal default-deny decisions.
- Attribute each event to the host, network, direction, protocol, opaque policy identifier, decision reason, and the exact locally applied revision and enforcement fingerprint when known.
- Record endpoint identifiers only when the local address-to-endpoint mapping is current and unambiguous. Mark attribution unknown otherwise.
- Keep collection opt-in and host-local by default. Remote export is separately configured, authenticated, and bounded. Do not add mandatory telemetry.
- Omit packet payload, raw source/destination addresses, ports, DNS names, and raw network tuples by default.
- Keep capture asynchronous and bounded. Collector loss, backpressure, or unavailability must never change a packet verdict or block dataplane reconciliation.
- Store decisions separately from management lifecycle audit events with independent retention and indexes.
- Expose paginated local reads and collector health, retained-event counts, and suppressed/dropped-event counts.

## Proposed behavior

When enabled, the dataplane adds NFLOG capture immediately before selected first-packet verdicts. Rules identify a stable opaque policy ID and applied generation; the logging rule uses zero packet snap length and leaves the existing counter and verdict intact. Explicit policy decisions are captured on `ct state new` packets. Established allow/reply counter rules are not logged. A terminal default-deny rule names otherwise unmatched new flows before dropping them. Explicit reply-deny and anti-spoof decisions are captured only where they can be distinguished without logging every packet in a long-lived flow.

A shared Linux collector subscribes to a configured NFLOG group, parses only the required metadata, and never stores packet payload. Its receive buffer and work queue are bounded. Per-host and per-network token buckets limit event rate; when a limit or queue is reached, the collector increments a suppressed/dropped counter and continues. Reply-deny NFLOG rules are additionally limited in-kernel to 10 events per second with a burst of 50 per rule, so long-lived denied flows do not generate an NFLOG message for every packet. A decision record includes an attribution state. The collector uses a locally published applied revision/fingerprint map from the enforcement owner; it never substitutes controller desired state for what the host installed.

Decision events use a separate local SQLite store/table with configurable event and age limits, transactional trimming, and newest-first pagination. The lifecycle `audit_events` schema, `/v1/audit` route, and retention cap remain independent. A local CLI command reads decision events and collector status. Any API export to a controller is a separately enabled batch path with authentication, strict size limits, and explicit remote retention; it is off by default.

## Security and operational constraints

Ingress anti-spoof decisions can identify the veth-backed endpoint. For local
or bilateral peering flow policies with exactly one endpoint selector, the
compiler uses the unique selected endpoint for allow, deny and sampled
reply-deny. The selected endpoint can be the source or destination.

For local policies with only subnet selectors, IPv4 and IPv6 new-flow allow
and deny decisions identify a Namespace or Docker source when the router ingress
interface and source address both match. The local attachment and validated
policy inventories must agree on the opaque ID, network, subnet and address.
Unmatched traffic, remote-only sources, VM TAPs, ambiguous identities, two-sided
selectors, terminal default-deny and subnet-scoped reply-deny retain unknown
attribution.

The compiler installs mutually exclusive zero-snaplen observers before the
enforcement rule. An exact match emits a v2 prefix carrying the opaque endpoint
ID. Fallbacks emit v1. Each policy can expand for up to 64 endpoints, within
a total budget of 4,096 observers per router. A policy exceeding either budget
uses one unknown observer. If the baseline alone exceeds the router budget,
combined reconciliation installs enforcement alone, and a capture-only update
clears prior observers and reports the limit.

The collector verifies the event generation against the applied context. Queued
records from before a same-address endpoint replacement lose their endpoint ID,
revision and fingerprint. Packet addresses and ingress interfaces are used only
in the installed match expressions.

- NFLOG prefixes contain no human policy name, endpoint name, network name, address, port, or other user-supplied text. They carry only versioned opaque IDs and generation data.
- The collector validates message lengths, attributes, family, protocol, group, and identifier encoding; malformed messages are dropped and counted.
- The collector uses a bounded receive buffer, queue, batch size, rate, storage limit, and retention age. Dataplane verdict execution never waits for SQLite or a remote API.
- SQLite files are root-owned mode `0600`, use a separate path from lifecycle state, and reject symlinks and unsafe sidecars.
- A stale or missing applied-revision map marks events unknown; it never reports an unverified revision.
- Collection is disabled by default, does not send events to a network by default, and does not capture packet payload or raw tuples.

## Acceptance

- Privileged Linux tests record allowed new flows, explicit denies, terminal default denies, and supported anti-spoof/reply-deny decisions for IPv4 and IPv6.
- Local and helper NFLOG acceptance checks the stored source ID against the current endpoint inventory. An unmanaged source on the local subnet and a remote-only source arriving over WireGuard produce unknown policy decisions. Remote acceptance also checks the exported event.
- The collector replacement regression feeds queued allow and deny records from the prior generation and checks that both lose attribution. Dataplane tests exercise the 64-endpoint boundary and the 4,096- and 4,097-observer cases.
- Established packets do not create repeated decision events; repeated new-flow attempts respect rate limits and expose suppression counts.
- Policy replacement changes the event generation only after atomic firewall application; an unknown generation is marked unknown rather than guessed.
- Collector restart preserves local events and retention limits. Flood tests remain bounded and do not change packet verdicts when the collector is stopped or full.
- Event rows contain no raw packet payload, addresses, ports, DNS names, or tuple data under default configuration.
- Pagination and collector-status reads are authenticated and read-only. Lifecycle audit pagination and retention are unchanged.
- Remote event export is disabled by default and has bounded batch and storage behavior when explicitly enabled.
- CI formatting, linting, unit tests, privileged Linux acceptance, and the full existing matrix pass.
