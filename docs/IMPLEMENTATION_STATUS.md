# Design implementation status

This file tracks the implementation against [`DESIGN.md`](../DESIGN.md). A checked item means code and verification exist for the stated scope; it does not claim that later roadmap releases are complete.

## Current milestone

The local v0.1 path is implemented and exercised on Linux:

- Rust workspace with shared configuration types, SQLite desired state, transactional endpoint address allocation, CLI, daemon, and versioned HTTP API.
- One private Linux router namespace per network and a separate namespace per endpoint, connected through point-to-point veth links.
- IPv4 and IPv6 routing stays inside the network. The host forwarding sysctls are not changed; only the private router namespace forwards.
- `nftables` default-deny forwarding, explicit TCP/UDP/ICMP rules, deny-before-allow precedence, anti-spoof checks, and connection replies tied to their original allowed flow.
- `vnet run` drops Linux capabilities for the workload, preserves its exit status, and removes the endpoint on ordinary exit.
- `vnet run` forwards shutdown signals to the workload, waits for it, preserves signal-based status, then removes the endpoint.
- Dataplane reconciliation repairs a crash-interrupted endpoint veth when only one peer remains.
- The CLI supports network apply, endpoint creation and deletion, listing, run, network deletion, and prerequisite diagnostics through `vnet doctor`.
- The HTTP API enforces revision preconditions for mutations, returns ETags, and attaches validated request IDs.
- A WireGuard overlay crate now validates peer identity separately from tunnel keys, enforces prefix ownership per isolated context, and has a namespace-scoped Linux reconciler. Its UDP socket can remain in a separate underlay namespace while the interface and routes stay in the tenant namespace. A privileged test confirms encrypted traffic between two namespaces using root for underlay. Node enrollment and a cross-host control loop are not connected yet.
- The dataplane builds a network-scoped DNS registry from persisted endpoints, serves authoritative UDP/TCP A/AAAA records inside each router namespace, configures endpoint-local resolvers, and refreshes or removes records with endpoint lifecycle changes. DNS-over-TCP connections and frames are bounded; each endpoint interface can reach only TCP/UDP port 53 on its own router. Keep `vnet-agent` running to serve DNS for long-lived endpoints created separately; direct `vnet run` serves DNS for that command's lifetime.
- A separate identity store provides expiring one-time enrollment tokens, authorized prefixes, key rotation, and revocation. The loopback admin API exposes token issuance, one-time enrollment, peer listing, key rotation, and revocation. An identity-to-overlay adapter now verifies local membership/key ownership and builds WireGuard config from active authorized peers, but it does not run a control loop or propagate identity changes; remote enrollment transport and authenticated control-channel TLS are not connected yet.

The daemon API stores desired state, requires a protected bearer-token file, and caps request bodies. It defaults to loopback HTTP; remote binds require a server certificate/key and an operator-provided CA for mutual TLS client verification. The `vnet-agent` process periodically reconciles persisted desired state into the local dataplane and records applied revisions and failures. TLS protects API transport, but an agent control channel and remote enrollment protocol are not implemented.

## Roadmap coverage

| Design area | State | Remaining work |
|---|---|---|
| v0.1 local namespaces, addressing, routing, CLI, default deny | Partial | Broader crash recovery for stale namespaces and partial firewall state, overlapping-network integration coverage, and supported kernel matrix |
| v0.2 declarative policy, anti-spoofing, privilege separation | Partial | Policy and source validation are enforced; replace direct privileged CLI operations with a narrow helper and document revocation/audit behavior |
| v0.3 WireGuard, node enrollment, remote agents | In progress | Identity authorization can produce overlay config and the overlay socket can use a separate underlay namespace; add authenticated agent control transport, reconciliation, rotation/revocation propagation, and cross-host tests |
| v0.4 private DNS, NAT, ingress, integrations | In progress | Private UDP/TCP A/AAAA DNS is reconciled into isolated router namespaces with endpoint-local resolver configuration; forwarding, gateway/NAT enforcement and container/VM adapters remain |
| v0.5 metrics and diagnostics | Partial | `doctor` prerequisite diagnostics and read-only stored-state `vnet stats` counts exist; live counters, traffic metrics, observability and optional acceleration remain |
| v1.0 HA, stable API, packaging, security review | Not implemented | Single-controller correctness and migrations first; HA, signed/reproducible packages, API stability and independent security review |

## Verification evidence

The CI workflow runs formatting, Clippy with warnings denied, Rust tests, and a privileged Linux namespace integration script. The integration script currently verifies:

- Configured IPv4 and IPv6 flows can pass.
- Configured IPv4 and IPv6 ICMP flows can pass.
- An explicit deny overrides an allow.
- A forged IPv4 source is blocked.
- Forged IPv4 and IPv6 source addresses are blocked even when the legitimate subnet policy allows the flow.
- Two networks with overlapping IPv4 prefixes and addresses reach only their own same-address service.
- Endpoints have no default route.
- `vnet run` preserves a nonzero workload exit status, forwards termination signals, and cleans up after exit.
- A privileged dataplane test moves one endpoint veth peer out of its namespace, then verifies reconciliation restores the pair.
- A privileged DNS integration resolves IPv4 over UDP and TCP and IPv6 over UDP in isolated workloads, verifies per-network answers for overlapping networks, and checks that deleted endpoints stop resolving.
- A privileged WireGuard integration keeps tunnel interfaces in separate namespaces while their UDP sockets use the root underlay namespace, then verifies encrypted traffic crosses between them.
- Identity API tests cover one-time token enrollment, active peer listing, expected-key rotation, revocation, and authentication.
- `vnet stats` tests count persisted networks, endpoints, and applied/pending/failed revisions without creating a missing database.
- A Rustls handshake test rejects a client without a certificate and accepts a client certificate signed by the configured CA.

Local WSL2 runs also confirmed those paths using Linux 6.18, `iproute2`, and `nftables`. This is not a substitute for the design's multi-distribution test matrix, stress tests, performance measurements, failure injection, or independent security review.

## Deliberate current limits

- The local identity API can register authorized node keys and an administrator-managed WireGuard underlay endpoint. Peer snapshots and the identity-to-overlay config bridge include the endpoint, but no remote node can join or exchange packets with another host. WireGuard is not wired to controller or agent desired state, even when `encryption = "wireguard"` appears in desired config. Underlay socket namespace support is a low-level foundation only.
- `dns.enabled` serves network-scoped UDP/TCP A/AAAA records locally. Gateway/NAT fields and container/VM integration sections remain schema only.
- The HTTP API can use mutual TLS on a non-loopback bind and still requires a bearer token. Client certificates are trusted through the configured CA; all API clients currently share administrator-level bearer permissions. Remote agent enrollment and control are not implemented.
- The Rust dataplane invokes Linux `ip`, `sysctl`, and `nft` commands. It is not netlink based and has not had independent security review.
- vNET network namespaces do not provide filesystem or process isolation. Workloads share the host filesystem view unless the operator supplies another isolation layer.
- Private DNS serves UDP/TCP A/AAAA records only. It never forwards external names; out-of-zone queries are refused. EDNS response sizing and DNSSEC are not implemented.
- DNS is an explicit router-local infrastructure exception: enabled networks allow endpoint interfaces to reach TCP/UDP port 53 on their own router namespace only.
- DNS server threads and resolver files follow the process performing reconciliation. Run `vnet-agent` continuously when endpoints are managed with separate CLI/API commands; direct CLI `vnet run` keeps its DNS server only while the workload command runs.
