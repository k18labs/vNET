# Explicit DNS Forwarding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add opt-in, suffix-scoped DNS forwarding to configured upstream IP endpoints while preserving vNET's private-zone authority and default refusal.

**Architecture:** Add default-empty forwarding rules to `DnsSpec`, validate them at configuration boundaries, serialize them in DNS registry snapshots, and resolve the most-specific matching suffix to an ordered upstream list. The router-local DNS owner forwards over the same transport as the client query, applies strict bounds and response matching, and retains the existing no-forward default.

**Tech Stack:** Rust, Serde, Hickory Proto, Tokio UDP/TCP, SQLite-backed desired state, Linux network namespaces.

**Spec:** [2026-12-14-dns-forwarding-design.md](../specs/2026-12-14-dns-forwarding-design.md)

## Global Constraints

- Forwarding rules are empty by default; every forwarded DNS suffix and upstream is operator configured.
- The private vNET DNS zone always wins and is never forwarded, including NXDOMAIN.
- Unmatched out-of-zone names remain REFUSED; forwarding failures return SERVFAIL.
- Forwarding uses literal upstream socket addresses; do not resolve upstream names.
- Use configured upstream order and a 1 second timeout per upstream, with at most 4 upstreams per rule and a 4 second total query bound.
- Support at most 32 forwarding rules per network and cap each DNS message at 4,096 bytes.
- UDP replies honor the request's EDNS payload, default to 512 bytes without EDNS, and never exceed 1,232 bytes; truncated replies set TC.
- Bound in-flight UDP query work to 64; retain the existing TCP connection and per-connection query limits.
- DNS snapshot version 1 remains accepted as forwarding disabled; newly exported snapshots use version 2.
- Do not add DNS answer caching, implicit public resolvers, DNSSEC, or plaintext fallback paths.

## Review Focus

- A forwarding suffix that also contains the private zone must not leak private names; test local NXDOMAIN precedence.
- Nested suffixes must select the most-specific rule; test `example.net` versus `internal.example.net`.
- An upstream must not receive a mismatched ID or question as the answer; test ID and question mismatch fallback.
- A silent first upstream must not exceed the total deadline before trying the next configured upstream; test timeout/fallback ordering.
- An oversized upstream UDP answer must honor client EDNS sizing and TC; test both small and large advertised limits.
- Legacy version 1 snapshots must round-trip with forwarding disabled; test snapshot compatibility.

---

### Task 1: Add validated forwarding configuration

**Files:**
- Modify: `crates/core/src/lib.rs`
- Test: `crates/core/src/lib.rs` unit tests
- Modify: `DESIGN.md` configuration example

**Interfaces:**
- Produce `DnsForwardingRuleSpec { zone: String, upstreams: Vec<SocketAddr> }`.
- Extend `DnsSpec` with `#[serde(default)] forwarding: Vec<DnsForwardingRuleSpec>`.
- Validation accepts at most 32 unique zones and 1–4 upstreams per rule; reject port zero, unspecified, loopback, multicast, and broadcast upstream addresses.

- [x] Write failing tests for default-empty deserialization, valid dual-stack upstream literals, duplicate zones, invalid zones, empty/oversized upstream lists, and non-unicast addresses.
- [x] Run the focused core validation tests and confirm the new cases fail for the missing fields/validation.
- [x] Implement the schema and validation with default behavior preserving existing TOML configurations.
- [x] Run focused core tests and formatting.
- [x] Update the configuration example and Apache-2.0 project documentation.
- [x] Commit the configuration boundary change (`321e838e Add validated DNS forwarding config`).

### Task 2: Carry forwarding rules through DNS registry snapshots

**Files:**
- Modify: `crates/dns/src/lib.rs`
- Modify: `crates/dns/src/control.rs`
- Modify: `crates/dataplane/src/lib.rs`
- Test: DNS registry and control module tests

**Interfaces:**
- Add a DNS-level forwarding rule containing a validated `Fqdn` suffix and ordered upstream `SocketAddr`s.
- Add registry lookup that returns the upstream list for the longest matching allowed suffix outside the private zone.
- Implement `Registry::forwarding_upstreams(network: &str, name: &Fqdn) -> Result<Option<Vec<SocketAddr>>, DnsError>`; return an owned list so callers can release the registry lock before awaiting network I/O.
- Add version 2 snapshot forwarding fields with `#[serde(default)]`; continue accepting version 1 as disabled forwarding.
- Export the `DnsSpec` forwarding rules in both the agent's desired DNS snapshot and local DNS owner replacement snapshots.

- [x] Write failing tests for most-specific suffix selection, private-zone exclusion, default disabled forwarding, version 1 snapshot compatibility, and version 2 snapshot round-trip.
- [x] Run the focused DNS registry/control tests and confirm failures.
- [x] Implement registry lookup and snapshot version handling.
- [x] Connect validated core configuration to both DNS snapshot construction paths.
- [x] Run focused core/DNS tests and formatting.
- [ ] Commit the snapshot propagation change.

### Task 3: Forward matching DNS requests with bounded UDP and TCP I/O

**Files:**
- Modify: `crates/dns/src/server.rs`
- Test: `crates/dns/src/server.rs` unit tests with local mock upstreams

**Interfaces:**
- Replace synchronous response-only routing with an async request handler that first resolves private authoritative data, then conditionally forwards out-of-zone queries.
- Forward UDP client queries over upstream UDP and TCP client queries over upstream TCP, preserving request semantics.
- Try upstreams in configured order, each under a one second timeout, and return SERVFAIL after bounded failure.
- Accept only parsed responses with response message type, matching transaction ID, and the same single question.
- Bound upstream datagrams/frames and final responses to 4,096 bytes; enforce UDP client EDNS and 1,232-byte cap with TC truncation.
- Keep at most 64 UDP requests in flight; drop excess datagrams without unbounded task creation.

- [x] Write failing mock-upstream tests for UDP/TCP forwarding, record types beyond A/AAAA, and mismatched responses with configured fallback.
- [x] Write failing tests for UDP truncation and bounded behavior against nonresponsive upstreams.
- [x] Run the focused DNS server tests and confirm failures.
- [x] Implement the async forwarding path and bounded concurrency.
- [x] Run the complete `vnet-dns` test suite and formatting.
- [x] Commit the forwarding server change (`dec193a4 Add explicit DNS suffix forwarding`).
- [x] Add privileged router-namespace integration coverage for forwarding, including private-zone refusal to leak and configured suffix success.

### Task 4: Document deployment behavior and publish full acceptance

**Files:**
- Modify: `docs/API.md`
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Modify: `README.md`
- Modify: `docs/superpowers/specs/2026-12-14-dns-forwarding-design.md`
- Modify: this plan

- [x] Document suffix configuration, upstream reachability from the router namespace, privacy behavior, default refusal, timeout, and response limits.
- [x] Update implementation status with the forwarding acceptance evidence at that milestone. DNSSEC and caching were not implemented then; each was added later in a separate approved design.
- [ ] Run the DNS package tests and full repository CI acceptance relevant to config, API, Linux networking, and QEMU.
- [ ] Verify the current PR head and push commits to `feature/manual-overlay-reconcile`.
- [ ] Mark this plan complete only after all checks for the pushed head finish successfully.
