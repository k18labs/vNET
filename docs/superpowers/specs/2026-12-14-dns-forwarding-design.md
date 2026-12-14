# Explicit DNS Forwarding Design

## Intent

Allow workloads to resolve selected external or private upstream DNS zones through vNET's router-local DNS service, while keeping private vNET names isolated and all unconfigured names refused. Forwarding is opt-in per network and per DNS suffix.

## Configuration

Extend `DnsSpec` with a default-empty `forwarding` list. Each entry contains an absolute DNS `zone` suffix and one or more literal upstream `SocketAddr` values, for example:

```toml
[dns]
enabled = true
domain = "production.vnet.internal"

[[dns.forwarding]]
zone = "example.net"
upstreams = ["192.0.2.53:53", "[2001:db8::53]:53"]
```

No forwarding rules preserves the existing behavior. Validate names with the existing DNS name rules; require a nonempty bounded upstream list, a nonzero port, and unicast literal IP addresses. Limit the rule and upstream counts. Reject duplicate zone rules. When multiple suffixes match, select the most specific zone.

## Resolution behavior

The router's private authoritative zone always takes precedence. Existing names, missing names (NXDOMAIN), and missing record types (NODATA) inside that zone are answered locally and never forwarded. An out-of-zone query is forwarded only when it matches a configured suffix; all other out-of-zone queries remain REFUSED. Forward all query types that the upstream can answer.

Send UDP queries to upstreams over UDP and TCP queries over TCP, in configured order with bounded per-upstream timeouts and an overall query deadline. Accept only well-formed responses matching the request ID and question. Try the next configured upstream after a transport error, timeout, malformed response, or mismatched answer; return SERVFAIL if all configured upstreams fail. Never discover upstreams through DNS, use public resolvers implicitly, or fall back to plaintext alternate routes.

UDP replies remain bounded by the client's EDNS size and vNET's 1,232-byte ceiling (512 bytes without EDNS); set TC when records must be removed. TCP messages remain bounded by the existing 4,096-byte limit. Upstream responses do not bypass either limit.

## Snapshot and runtime

Carry forwarding zones and upstream socket addresses in the versioned DNS registry snapshot. Older snapshots without forwarding remain valid with forwarding disabled. The DNS owner runs inside the private router namespace and uses its configured routes to reach upstreams. Existing endpoint policy and gateway rules remain unchanged; operators must configure reachable, authorized paths for upstream traffic. A missing route or unreachable upstream produces SERVFAIL, not an alternate resolver path.

## Security and privacy

Forwarding rules are network-scoped. A network cannot use another network's private registry. Names are sent only to the explicitly listed upstreams for matching suffixes. Do not forward names in the local authoritative zone, even when a configured forwarding suffix also matches them. Do not cache forwarded answers in the first implementation.

## Acceptance

- Default configuration continues to refuse out-of-zone queries and answers private-zone queries locally.
- Matching suffixes are forwarded to only their configured upstreams; unmatched suffixes remain refused.
- More-specific suffix rules select their own upstreams.
- Private-zone NXDOMAIN never leaks to an upstream.
- UDP and TCP forwarding work for A, AAAA, and other supported upstream record types.
- Timeout, malformed, and mismatched upstream replies fail closed and follow the bounded fallback order.
- EDNS payload caps and TC behavior hold for forwarded replies; TCP and connection limits remain enforced.
- Forwarding rules survive desired-state snapshots, agent restart, and same-revision DNS owner repair.
