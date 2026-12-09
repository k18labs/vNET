# Design implementation status

This file tracks the implementation against [`DESIGN.md`](../DESIGN.md). A checked item means code and verification exist for the stated scope; it does not claim that later roadmap releases are complete.

## Current milestone

The local v0.1 path is implemented and exercised on Linux:

- Rust workspace with shared configuration types, SQLite desired state, transactional endpoint address allocation, CLI, daemon, and versioned HTTP API.
- One private Linux router namespace per network and a separate namespace per endpoint, connected through point-to-point veth links.
- IPv4 and IPv6 routing stays inside the network. The host forwarding sysctls are not changed; only the private router namespace forwards.
- `nftables` default-deny forwarding, explicit TCP/UDP/ICMP rules, deny-before-allow precedence, anti-spoof checks, and connection replies tied to their original allowed flow.
- `vnet run` drops Linux capabilities for the workload, preserves its exit status, and removes its own endpoint incarnation on ordinary exit. It holds the network writer until the child has entered the pinned namespace, then releases the writer for the workload lifetime. A same-name replacement receives a new persistent endpoint ID. IPv4 allocation reserves its /31 transit slot in the same SQLite transaction and retains old slots until teardown is acknowledged.
- `vnet run` forwards shutdown signals to the workload, waits for it, preserves signal-based status, then removes the endpoint.
- Dataplane reconciliation repairs a crash-interrupted endpoint veth when only one peer remains.
- Reconciliation validates endpoint subnet membership, transit addresses and the DNS registry before changing the router. It disables forwarding in the private router and rebuilds the dedicated nftables table in one transaction. If the kernel rejects a disable request, vNET installs an emergency forwarding chain that drops IPv4 and IPv6 traffic. A successful retry clears that guard as it installs the desired policy. Forwarding resumes after endpoint links and DNS are ready. If both disabling forwarding and installing the guard fail, vNET reports both errors.
- The CLI supports network apply, endpoint creation and deletion, listing, run, network deletion, and prerequisite diagnostics through `vnet doctor`.
- The HTTP API enforces revision preconditions for mutations, returns ETags, and attaches validated request IDs.
- The `vnet-sdk` Rust crate provides an authenticated async typed client for network reads and revisioned endpoint creation, with structured HTTP errors and no implicit retries.
- The Linux `vnet overlay reconcile` command applies active, identity-authorized WireGuard peers to the network's private router namespace using explicit local tunnel addresses and a protected key file. The interface and routes stay in the private namespace, and the UDP socket stays in the root network namespace.
- Overlay reconciliation protects configured local tunnel IPs in every routing table and rejects both more-specific and less-specific overlaps with protected routes in the target table. Distinct tunnel hosts can share a connected WireGuard subnet. Ordinary unicast defaults permit more-specific routes, while blackhole and prohibit defaults protect the whole family.
- New direct routes use protocol 242 and metric 4242. Cleanup checks Linux family-specific selectors and preserves ambiguous routes, including mixed-protocol IPv6 sibling groups. Local tunnel addresses and their connected networks are checked against protected routes. Local writers serialize authorization reads and kernel updates by router. External writers must share the writer lock to close the inspection-to-add and inspection-to-delete windows.
- WireGuard credentials and endpoints are membership-scoped. Schema version 3 quarantines shared legacy keys. An owned interface carries a creation receipt binding its namespace, socket origin and kernel object. Legacy unmarked devices require operator decommissioning. Reconciliation withdraws revoked peers before routing conflicts and tears down an owned tunnel on local revocation.
- The dataplane builds a network-scoped DNS registry from persisted endpoints, serves authoritative UDP/TCP A/AAAA records inside each router namespace, configures endpoint-local resolvers, and refreshes or removes records with endpoint lifecycle changes. DNS-over-TCP connections and frames are bounded; each endpoint interface can reach only TCP/UDP port 53 on its own router. One process owns the listener. Other reconcilers replace its registry or stop it over an authenticated Unix socket and wait for acknowledgment before enabling forwarding.
- A separate identity store provides expiring one-time enrollment tokens, authorized prefixes, key rotation, and revocation. The loopback admin API exposes token issuance, one-time enrollment, peer listing, key rotation, and revocation. The identity-to-overlay adapter verifies local membership and key ownership and builds WireGuard configuration from active authorized peers.

The daemon API stores desired state, requires a protected bearer-token file, and caps request bodies. It defaults to loopback HTTP; remote binds require a server certificate/key and an operator-provided CA for mutual TLS client verification. The `vnet-agent` process periodically reconciles persisted desired state into the local dataplane and records applied revisions and failures.

The remote authority control plane is implemented behind optional mTLS agent API configuration. Agent certificates are fingerprint-bound to active node/network memberships and rechecked on each request. Pull challenges issue bounded grants only from clean, generation-fenced node snapshots; status reports are scoped to issued grants and monotonic sequences. Admin routes can assign endpoint ownership per node and read each node's last status, desired revision, publication state, report age and grant deadline. Status survives grant pruning and restart. Endpoint unassignment and deletion persist cleanup tombstones until an agent acknowledges cleanup or the endpoint is reassigned. Authority snapshots are dirtied before relevant API mutations and recovered before the daemon starts listening. A protected cross-process publication lock serializes participating daemon writers and rejects publication after lock contention. The Linux dataplane exposes a remote writer with a persistent controller/node ownership marker and a separate early-drop nftables gate whose IPv4 and IPv6 grants expire in the kernel.

The Linux `vnet-agent` can pull and validate controller snapshots over mTLS, persist a revision watermark, apply assigned policy and WireGuard peers using explicit local key/address settings, check policy, DNS, overlay and gate health, and arm the dual-stack gate only for the remaining grant time. It closes the gate before withdrawal and reports applied, degraded, expired or withdrawn status. Same-revision renewal inspects the live dataplane and repairs drift before extending the lease. The timed nftables expiry test passes in privileged CI. A privileged integration script emulates two isolated router/workload views on one kernel and verifies initial encrypted cross-router traffic, policy deny/restore, grant expiry, agent restart recovery, and certificate revocation. The emulation shares a kernel root UDP underlay and does not establish physical multi-host security acceptance.

## Roadmap coverage

| Design area | State | Remaining work |
|---|---|---|
| v0.1 local namespaces, addressing, routing, CLI, default deny | Partial | Broader crash recovery for stale namespaces and partial firewall state, overlapping-network integration coverage, and supported kernel matrix |
| v0.2 declarative policy, anti-spoofing, privilege separation | Partial | Policy and source validation are enforced; replace direct privileged CLI operations with a narrow helper and document revocation/audit behavior |
| v0.3 WireGuard, node enrollment, remote agents | In progress | Manual and remote-agent overlay reconciliation work on Linux. mTLS pull/status, scoped credentials, generation-fenced node snapshots, endpoint assignment, a fail-closed lease gate and bounded automatic policy/WireGuard application exist; physical multi-host acceptance remains |
| v0.4 private DNS, NAT, ingress, integrations | In progress | Private UDP/TCP A/AAAA DNS is reconciled into isolated router namespaces with endpoint-local resolver configuration; forwarding, gateway/NAT enforcement and container/VM adapters remain |
| v0.5 metrics and diagnostics | Partial | `doctor` prerequisite diagnostics and read-only stored-state `vnet stats` counts exist; live counters, traffic metrics, observability and optional acceleration remain |
| v1.0 HA, stable API, packaging, security review | Not implemented | Single-controller correctness and migrations first; HA, signed/reproducible packages, API stability and independent security review |

## Verification evidence

The CI workflow runs formatting, Clippy with warnings denied, Rust tests, and privileged Linux namespace integrations, including the same-kernel two-agent lifecycle harness. The automated coverage below also includes privileged CLI tests run locally.

- Configured IPv4 and IPv6 flows can pass.
- Configured IPv4 and IPv6 ICMP flows can pass.
- An explicit deny overrides an allow.
- A forged IPv4 source is blocked.
- Forged IPv4 and IPv6 source addresses are blocked even when the legitimate subnet policy allows the flow.
- Two networks with overlapping IPv4 prefixes and addresses reach only their own same-address service.
- Endpoints have no default route.
- `vnet run` preserves a nonzero workload exit status, forwards termination signals, and cleans up after exit.
- A privileged dataplane test moves one endpoint veth peer out of its namespace, then verifies reconciliation restores the pair.
- Privileged dataplane tests inject firewall, endpoint-link and partial forwarding activation failures, check both private-router forwarding sysctls and compare host settings. Additional tests cover an invalid endpoint late in a revision and a table missing its filter hooks.
- A privileged DNS integration resolves IPv4 over UDP and TCP and IPv6 over UDP in isolated workloads, verifies per-network answers for overlapping networks, and checks that deleted endpoints stop resolving. A privileged two-process regression exercises acknowledged updates and stops, lost acknowledgments, retry with forwarding disabled, rejection of endpoint-namespace peers, and replacement of the router namespace while the old listener is still alive, and IPv4/IPv6 family changes with both UDP and TCP queries. A timed-out network deletion leaves forwarding disabled and its endpoint snapshot available for retry. The agent reads each network’s current desired state under the same host writer lock used by CLI teardown, so a poll started before deletion cannot resurrect the router after cleanup.
- A privileged CLI test reconciles two independently enrolled router namespaces, verifies encrypted bidirectional traffic and unchanged tunnel state on a repeat run, and verifies that revocation removes the peer and its route. A second privileged test verifies that reconciliation preserves a preexisting same-name root interface.
- Identity API tests cover one-time token enrollment, active peer listing, expected-key rotation, revocation, and authentication.
- `vnet stats` tests count persisted networks, endpoints, and applied/pending/failed revisions without creating a missing database.
- A Rustls handshake test rejects a client without a certificate and accepts a client certificate signed by the configured CA.

Local WSL2 runs also confirmed those paths using Linux 6.18, `iproute2`, and `nftables`. This is not a substitute for the design's multi-distribution test matrix, stress tests, performance measurements, failure injection, or independent security review.

## Deliberate current limits

- Locally managed WireGuard reconciliation is manual. Operators configure each peer's reachable UDP endpoint in the identity store and run `vnet overlay reconcile` on each host after membership, endpoint, or key changes. Remotely managed Linux agents receive authorized peers from controller snapshots and require explicit host-local key, tunnel addresses, and listen port. Setting `encryption = "wireguard"` alone does not configure a locally managed tunnel. The Linux integration test applies both networks, creates workloads through the CLI, verifies a permitted encrypted flow and a denied reverse flow, and checks dual-stack revocation. Physical multi-host connectivity and policy remain unverified.
- `dns.enabled` serves network-scoped UDP/TCP A/AAAA records locally. Gateway/NAT fields and container/VM integration sections remain schema only.
- The HTTP API can use mutual TLS on a non-loopback bind and still requires a bearer token for administrator routes. Client certificates are trusted through the configured CA; administrator clients currently share bearer permissions. Separate mTLS agent pull/status routes and bounded grants exist, and Linux agents apply snapshots with automatic tunnel configuration. Physical multi-host acceptance remains in progress.
- Controller API mutations are serialized across daemon processes that use the same canonical database lock path. Direct database writers and processes configured with different database paths are outside this coordination boundary; run one authoritative database path per controller.
- Remote lease accounting subtracts challenge, staging, and verification time using a Linux boot-time clock, and rechecks expiry after arming. nftables starts its relative timeout when the kernel installs the grant, so command-dispatch delay and suspend behavior still require two-host/kernel acceptance measurements before claiming a strict wall-clock upper bound.
- The Rust dataplane invokes Linux `ip`, `sysctl`, and `nft` commands. It is not netlink based and has not had independent security review.
- Workloads share the host filesystem and process view unless the operator supplies another isolation layer. A workload launched as UID 0 can change files writable by their root owner even after `vnet run` drops its Linux capabilities. Run untrusted workloads under a separate UID and restrict their filesystem access.
- Private DNS serves UDP/TCP A/AAAA records only. It never forwards external names; out-of-zone queries are refused. EDNS response sizing and DNSSEC are not implemented.
- DNS is an explicit router-local infrastructure exception: enabled networks allow endpoint interfaces to reach TCP/UDP port 53 on their own router namespace only.
- The DNS listener lives as long as its owner process. Run `vnet-agent` for continuous service. The owner rebinds both sockets if its serving task exits and rejects updates until they are ready. On cached DNS-enabled revisions the agent sends a read-only probe that confirms the serving task is running. A missing, incompatible or unhealthy owner triggers guarded reconciliation even when the desired revision is unchanged. Cross-process DNS control requires runtime `SO_PEERPIDFD` support (Linux 6.5 or a compatible backport), reported by `vnet doctor`. A control timeout leaves forwarding disabled and the next reconcile sends the full desired registry again.


### Remaining distributed-network acceptance work

The single-host namespace tests cover two active tenant pairs with identical workload addresses, an allowed encrypted IPv4 flow and packet termination on a conflicted revocation. The two-agent harness exercises cross-router traffic and controller lifecycle on one kernel. Physical two-host operation, distributed tenant isolation, IPv6 workload traffic through the tunnel, MTU and PMTU behavior, continuous traffic during revocation, and active policy replacement still require acceptance evidence. Periodic same-revision drift repair remains open. Automatic WireGuard authorization propagation, gateway and peering enforcement, and independent security review remain open milestones.
