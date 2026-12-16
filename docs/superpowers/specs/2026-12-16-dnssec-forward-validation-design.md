# DNSSEC Validation for Forwarded Suffixes

**Status:** Approved for implementation under the vNET build goal

**Date:** 2026-12-16

## Intent

Validate DNSSEC for explicitly selected forwarded suffixes without treating an upstream AD bit as proof. Existing forwarding remains compatible for unsigned private zones and existing configuration.

## Design

- Add `validate_dnssec = false` to each `[[dns.forwarding]]` rule. Old files deserialize as false. Validation is selected by the most-specific matching suffix rule, like its upstream list.
- Use Hickory's in-process `DnssecDnsHandle` with its compiled root trust anchor and a vNET forwarding `DnsHandle` adapter. Pin `hickory-net` and `hickory-proto` to a reviewed fixed version at or above 0.26.4; enable only the `dnssec-ring` crypto feature. Keep upstream endpoints literal and suffix-scoped.
- Do not trust or relay upstream AD. The validator must inspect the signed answer and chain; only a locally verified secure result may set AD. A proven insecure delegation is returned with AD clear. A bogus proof, unavailable trust/validation state, or failed required chain lookup returns SERVFAIL. A validator outage never falls back to an unvalidated success for a validating rule.
- Preserve DNS client semantics: DO requests DNSSEC records; validation itself requests DNSSEC data upstream even when the client did not set DO, then strips DNSSEC-only records from a non-DO response. CD=1 is an explicit request for unchecked data: use the raw forwarder, preserve CD, and keep AD clear. Never let an upstream AD bit satisfy validation.
- The local authoritative vNET zone remains unsigned and is never forwarded; its responses always have AD clear.
- Bound the whole validation transaction, per-upstream attempts, Hickory request depth, NSEC3 work, response sizes, concurrency, and existing cache count/bytes. If a UDP upstream response is truncated, retry that upstream over TCP before validation.
- Keep the network-scoped response cache. Include validation mode in its key, never use cached data for CD or DO requests, preserve a validated response's AD bit on cache hits, and cache only after local validation succeeds. Continue applying TTL aging and registry-generation invalidation.
- Hickory's bundled trust anchor is immutable with the pinned dependency. A root-key rollover is delivered by a reviewed dependency release; do not import anchors from an untrusted upstream or provide an unvalidated runtime replacement path.

## Failure policy

- Valid signed data with a complete chain: return data and set AD only when the response's relevant RRsets and denial proof are Secure.
- Unsigned zone or authenticated insecure delegation: return data, clear AD.
- Bogus, malformed, timed out, incomplete, or indeterminate validation for a validating suffix: SERVFAIL, clear AD, and do not cache.
- CD client request: forward without local validation and clear AD, preserving the CD request bit.

## Acceptance

- Configuration parsing, serialization, CLI/API/OpenAPI parity and snapshots preserve the opt-in flag; legacy rules default to disabled.
- Deterministic offline Hickory fixtures now cover a valid signed positive answer, secure NXDOMAIN/NODATA, an insecure delegation, a mutated RRset, and an expired signature using a fixed test-only Ed25519 key and test trust anchor. The mock supplies the root DNSKEY used to validate the chain.
- Local mock-upstream adapter tests cover missing-chain failure, upstream AD spoofing, CD raw forwarding, DO record visibility, and DNSKEY chain fetches over IPv4/IPv6 UDP/TCP. Separate cache tests cover validation-mode keys, AD preservation, and CD/DO bypass.
- Deterministic tests exercise secure NXDOMAIN/NODATA through the production validation adapter and signed NSEC3 proofs above soft/hard iteration limits; insecure proofs clear AD and hard-limit proofs fail with SERVFAIL. Pending-future and slow-chain-request tests verify the production deadline wrapper cancels stalled validation work within its bound. Signed mock-upstream traffic is cached with AD preserved and becomes inaccessible after a registry generation change. The manual privileged WSL script passed through actual vNET router/workload namespaces for IPv4 and IPv6 clients over UDP/TCP, validating `example.com` with the bundled root anchor, observing DNSKEY chain fetches, and verifying CD clears AD. Its public DNS relay excludes it from deterministic CI. Still required: full five-second multi-upstream timeout and sustained NSEC3 computational stress.
- Integration confirms private authoritative names stay local and unsigned, unmatched zones remain refused, and no policy/listener/forwarding behavior broadens.
- The pinned Hickory version and features pass the repository's dependency/license/security checks. Its security fixes are verified against upstream release notes before merge.
