# Design implementation status

This file tracks the implementation against [`DESIGN.md`](../DESIGN.md). A checked item means code and verification exist for the stated scope; it does not claim that later roadmap releases are complete.

## Current milestone

The local v0.1 path is implemented and exercised on Linux:

- Rust workspace with shared configuration types, SQLite desired state, transactional endpoint address allocation, CLI, daemon, and versioned HTTP API.
- One private Linux router namespace per network and a separate namespace per endpoint, connected through point-to-point veth links.
- IPv4 and IPv6 routing stays inside the network. The host forwarding sysctls are not changed; only the private router namespace forwards.
- `nftables` default-deny forwarding, explicit TCP/UDP/ICMP rules, deny-before-allow precedence, anti-spoof checks, and connection replies tied to their original allowed flow.
- `vnet run` drops Linux capabilities for the workload, preserves its exit status, and removes the endpoint on ordinary exit.
- The CLI supports network apply, endpoint creation and deletion, listing, run, and network deletion.

The daemon API stores desired state. It is loopback-only, requires a protected bearer-token file, and caps request bodies. The `vnet-agent` process periodically reconciles persisted desired state into the local dataplane and records applied revisions and failures. Do not expose or tunnel the API; remote TLS and remote access are not supported.

## Roadmap coverage

| Design area | State | Remaining work |
|---|---|---|
| v0.1 local namespaces, addressing, routing, CLI, default deny | Partial | Crash recovery, deeper lifecycle/isolation coverage, and supported kernel matrix |
| v0.2 declarative policy, anti-spoofing, privilege separation | Partial | Policy and source validation are enforced; replace direct privileged CLI operations with a narrow helper and document revocation/audit behavior |
| v0.3 WireGuard, node enrollment, remote agents | Not implemented | Node identity/enrollment, key rotation/revocation, authenticated control transport, WireGuard peer and route reconciliation |
| v0.4 private DNS, NAT, ingress, integrations | Not implemented | Scoped DNS service/records and forwarding policy; explicitly authorized gateways, NAT and ingress; workload adapters |
| v0.5 metrics and diagnostics | Not implemented | Counters, stats, `doctor`, observability and optional acceleration |
| v1.0 HA, stable API, packaging, security review | Not implemented | Single-controller correctness and migrations first; HA, signed/reproducible packages, API stability and independent security review |

## Verification evidence

The CI workflow runs formatting, Clippy with warnings denied, Rust tests, and a privileged Linux namespace integration script. The integration script currently verifies:

- Configured IPv4 and IPv6 flows can pass.
- Configured IPv4 and IPv6 ICMP flows can pass.
- An explicit deny overrides an allow.
- A forged IPv4 source is blocked.
- Endpoints have no default route.
- `vnet run` preserves a nonzero workload exit status and cleans up after ordinary exit.

Local WSL2 runs also confirmed those paths using Linux 6.18, `iproute2`, and `nftables`. This is not a substitute for the design's multi-distribution test matrix, stress tests, performance measurements, failure injection, or independent security review.

## Deliberate current limits

- No remote node can join or exchange packets with another host. WireGuard is not configured by this implementation, even when `encryption = "wireguard"` appears in desired config.
- `dns.enabled`, gateway/NAT fields, and workload integration sections are schema only and are not active services.
- The HTTP API has no remote TLS and binds only to loopback; it requires a local bearer token and limits request size.
- The Rust dataplane invokes Linux `ip`, `sysctl`, and `nft` commands. It is not netlink based and has not had independent security review.
- vNET network namespaces do not provide filesystem or process isolation. Workloads share the host filesystem view unless the operator supplies another isolation layer.
