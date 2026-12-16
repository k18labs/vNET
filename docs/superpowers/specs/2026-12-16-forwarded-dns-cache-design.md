# Forwarded DNS Cache Design

**Status:** Implemented; awaiting PR CI
**Date:** 2026-12-16

## Intent

Reduce repeated upstream lookups for explicitly forwarded suffixes while preserving network isolation, upstream policy, DNS TTL semantics, and existing bounded UDP/TCP behavior.

## Scope

Add a bounded in-memory cache to the existing per-network DNS owner. Cache only responses returned for a query that the current registry authorizes to an explicit forwarding suffix. The cache has no persistent state and introduces no configuration or wire protocol changes.

DNSSEC validation is not part of this change. Never interpret an upstream AD bit as proof of validation. When a query asks for DNSSEC data with EDNS DO set, bypass caching so signature and denial records are never served past their original TTLs.

## Cache behavior

- Key entries by normalized lowercase QNAME, QTYPE, and QCLASS. Network scope is implicit in one cache instance per `AuthoritativeServer`.
- Cache only complete NOERROR positive answers. Use the minimum answer TTL, capped at one hour; TTL zero is not cacheable.
- Cache NXDOMAIN or NODATA only when an authority SOA is present. Use `min(SOA RR TTL, SOA.MINIMUM)`, capped at five minutes. Do not cache negative answers without an SOA.
- Do not cache SERVFAIL, REFUSED, malformed or mismatched responses, truncated responses, oversized entries, zero TTL, or DNSSEC DO queries.
- Use monotonic `Instant` expiry. On hits, subtract elapsed whole seconds rounded up before response encoding so a cached TTL is never extended by fractional time.
- Bound the cache to 1,024 entries and 2 MiB of serialized response data; each entry is at most 4,096 bytes. Evict expired entries first, then least recently used entries until both limits hold. Do not cache a response that cannot fit by itself.
- Cache hits pass through the existing transport-specific response encoders, preserving client EDNS payload caps and TCP frame bounds.
- Never hold the cache lock during upstream I/O or response encoding.
- Clear the cache synchronously when the DNS owner's validated registry replacement is applied. After the replacement acknowledgment, subsequent requests cannot use cached data from the old registry generation.

## Acceptance

- Repeated positive queries avoid a second upstream request and return TTL-aged records.
- Positive TTL zero bypasses storage; finite TTL expiration uses a monotonic clock.
- NXDOMAIN and NODATA require SOA and use the RFC 2308 minimum TTL rule.
- Separate server instances do not share cached data.
- Registry replacement clears cached data before acknowledging replacement.
- Capacity eviction maintains both configured entry and byte limits and removes least-recently-used live entries after expired entries.
- SERVFAIL, REFUSED, mismatch, truncation, DNSSEC DO, and oversized responses are not cached.
- Cached answers remain subject to UDP EDNS truncation and TCP message limits.
- Privileged router-namespace integration proves repeated lookup suppression and replacement invalidation.

## Security constraints

The cache is scoped to a DNS server instance for one network and can only be reached after current suffix authorization. It must not become a cross-network answer channel. Cache lifetime never exceeds authoritative positive or negative TTLs. It is volatile and contains no credentials. DNSSEC was outside the original cache implementation scope and was added later as a separate opt-in feature; validated responses use the same cache only after local chain validation and never rely on upstream AD. See [DNSSEC validation design](2026-12-16-dnssec-forward-validation-design.md).
