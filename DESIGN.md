# vNET — Technical Design Specification

**Organization:** K18Labs  
**Repository:** [`k18labs/vNET`](https://github.com/k18labs/vNET)
**Specification:** 0.1.0-draft  
**Status:** Target architecture; partially implemented and not security-audited

## 1. Vision

vNET is a lightweight, security-first, self-hosted virtual networking platform for applications, containers, virtual machines and physical infrastructure. It provides private addressing, isolated routing domains, encrypted distributed networking and declarative traffic authorization without requiring a cloud provider or Kubernetes.

**Networking without boundaries. Security by design.**

Unlike a conventional VPN, vNET manages entire virtual networks, their endpoints, subnets, routes, gateways and policies. It is intended to offer VPC-like capabilities on commodity Linux hosts.

## 2. Project identity and decisions

| Property | Proposed choice |
|---|---|
| Product | vNET |
| Organization | K18Labs |
| Language | Rust |
| License | Apache-2.0 |
| Platform | Linux first |
| CLI | `vnet` |
| Host daemon | `vnetd` |
| Configuration | TOML |
| Category | Software-defined networking |
| Deployment | Self-hosted, single or multiple hosts |

This document describes the target architecture and acceptance criteria. The linked repository contains a partial implementation; the status document tracks verified coverage and remaining work. Nothing here should be read as evidence of production readiness or a completed security review.

## 3. Goals and non-goals

- Security: default-deny policies, authenticated nodes, explicit network membership and least privilege.
- Lightweight: no mandatory Kubernetes, Docker, JVM or external database.
- Cloud independence: support bare metal, VPSs, VMs and home servers.
- Programmability: declarative configuration, CLI, versioned API and SDK.
- Distribution: connect workloads across physical hosts using authenticated encrypted transport.
- Application independence: native processes, containers and VMs.
- Maintainability: kernel-backed forwarding, small privileged surface and limited dependencies.

Non-goals for the initial release: custom cryptography, custom transport protocols, full application sandboxing, transparent public internet exposure, a general-purpose container runtime, Layer 2 broadcast extension, and production multi-controller consensus. Network isolation does not replace filesystem, process or VM isolation.

## 4. Architecture

```mermaid
flowchart TD
    UI[CLI / REST API / optional dashboard] --> CP[Control plane]
    CP --> NM[Network manager / IPAM / DNS]
    CP --> PM[Policy and identity managers]
    CP --> DB[(SQLite desired state)]
    CP -->|Authenticated control channel| A[Host A agent]
    CP -->|Authenticated control channel| B[Host B agent]
    A --> DA[Kernel routing and firewall A]
    B --> DBP[Kernel routing and firewall B]
    DA <-->|WireGuard encrypted overlay| DBP
    DA --> WA[Workload A]
    DBP --> WB[Workload B]
```

### 4.1 Control plane

Owns network definitions, subnet allocation, endpoint identity, node membership, routes and policies. Validates requests, persists desired state, publishes versioned configurations and tracks observed state. It is not in the application packet path.

### 4.2 Data plane

Each host agent reconciles desired state into Linux kernel networking objects. Kernel routing and filtering handle ordinary packets without a userspace forwarding loop. WireGuard provides encrypted cross-host transport. An optional gateway provides explicitly authorized ingress and egress.

### 4.3 Privilege boundary

Keep API parsing, orchestration and storage unprivileged where practical. A narrow privileged helper performs validated networking operations with only necessary capabilities. Local management sockets require filesystem permissions and peer authorization. Never expose a privileged helper directly to remote clients.

### 4.4 Reconciliation

Maintain desired and observed state separately. Every update has a monotonically increasing revision. Agents validate updates, apply compatible changes transactionally where supported, report status and retry recoverable errors. Stage changes before enabling traffic; remove permissions before removing isolation. Repeated application of the same revision must be idempotent.

## 5. Components

| Component | Responsibility |
|---|---|
| `vnet-core` | Shared types, validation and errors |
| `vnet-controller` | Desired state and orchestration |
| `vnet-agent` | Host reconciliation |
| `vnet-dataplane` | Kernel interfaces, routing and forwarding |
| `vnet-policy` | Policy validation and compilation |
| `vnet-overlay` | WireGuard peer and route management |
| `vnet-ipam` | Address allocation and reservation |
| `vnet-dns` | Private DNS and service discovery |
| `vnet-gateway` | Explicit ingress, egress and NAT |
| `vnet-identity` | Enrollment, authentication and revocation |
| `vnet-api` | Versioned management API |
| `vnet-cli` | Command-line interface |
| `vnet-sdk` | Typed client library |

Start with a small number of crates; split components when boundaries become useful rather than enforcing thirteen separate crates prematurely.

## 6. Networking model

| Primitive | Meaning |
|---|---|
| Network | Independent routing and policy domain |
| Subnet | Non-overlapping address range within a network |
| Endpoint | Attached workload with stable identity |
| Route | Authorized forwarding rule |
| Gateway | Controlled external connectivity |
| Policy | Traffic authorization rule |
| Peer | Explicit connection between networks |
| Node | Host running an agent |

```mermaid
flowchart TD
    I[Internet] --> G[Explicit ingress gateway]
    subgraph N[production: 10.100.0.0/16]
      G --> F[Frontend: 10.100.1.0/24]
      F -->|TCP 8080| B[Backend: 10.100.2.0/24]
      B -->|TCP 5432| D[Database: 10.100.3.0/24]
    end
```

### 6.1 Local networking

Use network namespaces for independent network stacks, virtual Ethernet pairs for workload attachment and isolated routing domains. VRFs may be used where appropriate, but a VRF alone is not a complete security boundary. TAP interfaces support VM integrations. Native process attachment must not imply process or filesystem isolation.

### 6.2 Distributed networking

Use routed Layer 3 overlays with WireGuard. Authenticate node membership separately from tunnel keys. Bind permitted source prefixes to authorized peers and validate route ownership. Keep overlapping networks in separate routing and tunnel contexts. Do not assume one global WireGuard routing table can distinguish overlapping prefixes. VXLAN is a possible later feature for explicit Layer 2 requirements, not an MVP dependency.

### 6.3 IPAM and DNS

Allocate addresses transactionally within the network and subnet scope. Reject duplicate allocations and overlapping subnets within a network. Reserve infrastructure addresses and reclaim leases safely after endpoint removal. Allow overlapping ranges between isolated networks. Private DNS records are scoped to the network and updated as endpoints change. Use explicit DNS forwarding policy; do not expose private names to unrelated networks. Cache only explicitly forwarded responses in a bounded per-network cache, honor DNS TTLs, and invalidate entries when the registry changes. DNSSEC validation is a separate capability and must not be inferred from an upstream AD bit.

### 6.4 Gateways and peering

No public listener or outbound internet access is enabled implicitly. NAT translates addresses but does not replace authorization. Peering requires explicit approval on both sides and route conflict checks. Overlapping prefixes require a separately designed translation strategy or must be rejected. Avoid implicit transitive peering.

Each side must also declare the same directional `[[peering_policies]]` rule in its network configuration before a flow is allowed. A rule names `source_network`, `source_subnet`, `destination_network`, `destination_subnet`, `protocol`, `ports`, and `action`. The source network's router enforces the source side's rule; the destination network's router enforces its own rule for that same flow. Both must allow it, and a deny on either side takes precedence. Revocation removes direct WireGuard peers and routes, rebuilds both network firewalls, and clears existing connection-tracking state before the bounded agent lease is renewed. Only directly approved networks are included in a snapshot; peering never creates a transit path.

### 6.5 Packet handling

Validate endpoint membership and source address, evaluate applicable policy, select the authorized route, and forward through the local or encrypted remote path. Enforce destination-side authorization as well. Return traffic is permitted only for authorized established flows. WireGuard interfaces use a configurable inner MTU (default 1420 bytes, minimum 1280 for IPv6). On Linux, each reconciliation checks the UDP socket namespace's route to every peer endpoint and lowers the tunnel MTU when the kernel reports a smaller route MTU, accounting for outer IP, UDP, WireGuard, and packet padding. This uses the kernel's current route and PMTU cache; reconcile again after the underlay path changes. IPv6 routers do not fragment forwarded packets, so ICMPv6 Packet Too Big delivery is required. Test both IP families and ICMP errors on constrained paths before production use.

## 7. Technology stack

| Technology | Role |
|---|---|
| Rust / Tokio | Core services and asynchronous I/O |
| Netlink | Linux network configuration |
| WireGuard | Encrypted cross-host transport |
| Network namespaces / veth | Workload networking |
| TUN/TAP | Virtual interfaces and VM integration |
| nftables | Initial stateful firewall |
| eBPF / Aya | Optional later acceleration and telemetry |
| VRF | Independent routing tables where appropriate |
| SQLite | Initial durable control-plane state |
| Axum / rustls | Management API and TLS |
| Clap / Serde | CLI and configuration |

Use established cryptographic implementations. Prefer kernel forwarding over a custom userspace packet engine. Establish a supported kernel and distribution matrix through testing before declaring compatibility.

## 8. Proposed CLI

```bash
vnet create production --cidr 10.100.0.0/16
vnet subnet create production/frontend --cidr 10.100.1.0/24
vnet subnet create production/backend --cidr 10.100.2.0/24
vnet run --network production --subnet frontend --name webserver -- node server.js
vnet expose add production webserver --external-address 198.51.100.10 --port 443 --target-port 3000 --protocol tcp
vnet policy apply production.toml
vnet apply production.toml
vnet status
vnet nodes list
vnet endpoints list
vnet routes list
vnet policy list
vnet stats
vnet doctor
```

`expose add`, `expose list`, and `expose remove` manage revisioned TCP/UDP ingress rules on the network's explicitly configured gateway. Each rule names the external unicast address and port, protocol, endpoint, and target port. `GatewaySpec.node_identity` identifies the uplink-owning node; the target endpoint must also be assigned to that node. The dataplane performs tuple-scoped DNAT and forwarding, preserves client source addresses, and does not terminate TLS. Removing the final ingress rule disables an ingress-only gateway while preserving any configured egress rules. `apply` supports validation, dry-run, revision conflict detection and structured output. Destructive commands require explicit intent. `run` preserves process exit status and cleans up endpoint resources.

## 9. Declarative configuration

```toml
schema_version = 1

[network]
name = "production"
cidr = "10.100.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "frontend"
cidr = "10.100.1.0/24"

[[subnets]]
name = "backend"
cidr = "10.100.2.0/24"

[[subnets]]
name = "database"
cidr = "10.100.3.0/24"

[[policies]]
name = "frontend-to-backend"
source = "frontend"
destination = "backend"
protocol = "tcp"
ports = [8080]
action = "allow"

[[policies]]
name = "backend-to-database"
source = "backend"
destination = "database"
protocol = "tcp"
ports = [5432]
action = "allow"

[dns]
enabled = true
domain = "production.vnet.internal"

[[dns.forwarding]]
zone = "example.net"
upstreams = ["192.0.2.53:53", "[2001:db8::53]:53"]

```

DNS forwarding is disabled when no `[[dns.forwarding]]` rules are configured. Rules scope literal upstream socket addresses to explicit suffixes. Private records in `production.vnet.internal` remain authoritative and are never forwarded, even when an upstream suffix also matches.

Gateway enablement and NAT configuration do not grant traffic permission. This example allows only the listed application flows plus necessary explicitly defined infrastructure traffic. Public exposure requires additional policy. Configuration must reject unknown security-sensitive fields, invalid CIDRs, missing references and ambiguous policies. Secrets must not be stored in ordinary TOML files. TOML files carry schema version 1; unversioned files remain compatible as version 1.

## 10. Management API and state

Use a versioned REST API, initially `/v1`, with resources for networks, subnets, nodes, endpoints, routes, policies, gateways and operations. Mutations return revision and reconciliation status; successful persistence does not imply successful deployment. Use scoped authorization, request limits, audit identifiers and optimistic concurrency. Define a stable error schema and idempotency semantics, and keep the machine-readable OpenAPI contract aligned with every routed operation. SQLite transactions protect allocation and desired-state updates; back up state and test migrations. Multi-controller consensus is deferred until after single-controller correctness.

## 11. Security architecture and threat model

Assets include workload traffic, isolation boundaries, node keys, control-plane state, policy integrity and management credentials. Assume untrusted workloads and external networks. The host kernel, privileged networking helper and authorized controller are trusted components. A compromised host administrator is outside the isolation guarantee for workloads on that host; remote hosts must still enforce their own authorization.

| Layer | Control |
|---|---|
| Identity | Authenticated enrollment, scoped credentials, rotation and revocation |
| Transport | WireGuard for data; authenticated TLS for control |
| Isolation | Independent network namespaces and routing domains |
| Policy | Default-deny stateful firewall and anti-spoofing |
| Runtime | Least privilege, narrow helper interface and hardened services |
| Audit | Configuration changes, identity events and policy decisions |

Threats to address include cross-tenant leakage, forged source addresses, unauthorized routes, stale policy, compromised enrollment credentials, DNS leakage, resource exhaustion and accidental public exposure. Validate both IPv4 and IPv6 policy behavior; disable unsupported paths explicitly until parity exists. Protect keys with restricted storage permissions. Avoid mandatory telemetry. Sign releases and pursue reproducible builds. Rate-limit management and enrollment operations. Never claim that encryption alone establishes workload authorization.

### 11.1 Policy semantics

Default deny; explicit deny takes precedence over allow. Match network identity, endpoint or subnet, direction, protocol and port. Treat infrastructure exceptions as explicit documented rules. Stateful return traffic must not create unrestricted reverse access. Revocation semantics must account for existing connection-tracking entries. Apply rules atomically where possible and test policy replacement under active traffic.

### 11.2 Failure handling

| Failure | Expected behavior |
|---|---|
| Controller unavailable | Keep last known valid policy for a bounded configured lease; reject new unauthorized changes |
| Agent restart | Reconcile persisted state; do not enable unfiltered forwarding |
| Invalid policy | Reject revision and retain last valid policy |
| Missing firewall enforcement | Disable affected forwarding paths |
| Tunnel loss | Report degraded status; no plaintext fallback |
| Credential revocation | Remove authorization and terminate affected connectivity according to documented policy |
| IPAM conflict | Reject allocation; never silently reuse an active address |
| Partial deployment | Report per-node status; isolate incomplete endpoints |

A disconnected node cannot receive immediate revocation; bounded leases trade availability for revocation latency. The operator configures the controller lease duration from 1 to 86,400 seconds, and each agent enforces its configured maximum.

## 12. Repository layout

```text
vnet/
├── Cargo.toml
├── crates/
│   ├── core/
│   ├── controller/
│   ├── agent/
│   ├── dataplane/
│   ├── overlay/
│   ├── policy/
│   ├── ipam/
│   ├── dns/
│   ├── gateway/
│   ├── identity/
│   ├── api/
│   ├── cli/
│   └── sdk/
├── ebpf/
├── integrations/
│   ├── docker/
│   ├── podman/
│   ├── libvirt/
│   └── kubernetes/
├── configs/
├── examples/
├── tests/
│   ├── integration/
│   ├── isolation/
│   ├── performance/
│   └── security/
├── benchmarks/
├── packaging/
├── docs/
├── .github/
├── DESIGN.md
├── SECURITY.md
├── LICENSE
└── README.md
```

Use a Rust workspace monorepo. Later-stage integrations and eBPF directories need not exist in the first implementation.

## 13. Testing and acceptance criteria

Unit-test CIDR arithmetic, IPAM, policy precedence, configuration parsing and state transitions. Integration-test isolated networks, endpoint lifecycle, routes, DNS, gateway rules and restart reconciliation on dedicated test hosts. Verify overlapping networks cannot communicate, unauthorized flows are denied, allowed flows succeed, policy updates do not create transient open paths, and IPv6 cannot bypass IPv4-only controls. Test malformed management input, expired credentials, controller outages, resource limits and partial deployment. Use CI formatting, linting, dependency auditing and integration tests. Require independent security review before production claims.

## 14. Performance targets

| Metric | Proposed target |
|---|---|
| Idle agent memory | ≤ 32 MB RSS |
| Idle CPU | ≤ 1% of one logical core |
| Native routing throughput | ≥ 95% of equivalent Linux baseline |
| Local endpoint creation | ≤ 250 ms |

These targets remain unverified on dedicated native hosts. The [benchmark suite](benchmarks/README.md) measures local routing, encrypted overlays, NAT, and filtering separately. It records hardware, kernel, MTU, packet sizes, flow count, throughput, packet rate, latency percentiles, and CPU where applicable. Compare local routing against a same-host routed Linux reference with equivalent stateful flow rules; a routing-only three-namespace control and direct-veth reference help attribute the added costs. Use the accepted-to-reconciled duration for the endpoint target and retain CLI end-to-end latency as a separate diagnostic. See [implementation status](docs/IMPLEMENTATION_STATUS.md) for measured virtualized results. Physical two-host overlay performance remains unmeasured.

## 15. Roadmap

| Release | Scope |
|---|---|
| v0.1 | Local namespaces, subnets, veth, IPAM, routing, CLI and baseline default-deny enforcement |
| v0.2 | Declarative policy, anti-spoofing, privilege separation and isolation tests |
| v0.3 | WireGuard overlays, node enrollment, remote agents and cross-host routing |
| v0.4 | Private DNS, service discovery, NAT, ingress and workload integrations |
| v0.5 | Optional eBPF acceleration, metrics and diagnostics |
| v1.0 | High availability, stable API, hardened packaging, documentation and security review |

Baseline isolation is a v0.1 requirement, not a feature to postpone until v0.2. Release gates depend on correctness and security tests, not calendar dates.

## 16. Competitive positioning

This table describes the intended vNET target architecture, not verified current capabilities. See [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md) for implementation and acceptance status.

| Capability | vNET target | Tailscale | Docker networking | Azure VNet |
|---|---|---|---|---|
| Self-hosted control plane | Yes | Via alternatives | Local management | No |
| Virtual subnets | Yes | Subnet routing | Yes | Yes |
| Native application attachment | Linux host process launch (`vnet run`) | Host-level | Primarily containers | VM/service-level |
| Encrypted overlay | Configured WireGuard on Linux | Yes | Optional | Configuration-dependent |
| Network isolation | Linux namespaces and nftables policy | Policy-based | Yes | Yes |
| Independent routing domains | Per-network Linux router namespaces | Limited | Network-dependent | Yes |
| Cloud independence | Yes | Yes | Yes | No |
| Declarative infrastructure | Planned | Partial | Yes | Yes |

This is a conceptual comparison, not a verified current feature audit. The vNET entries describe implemented Linux paths whose physical multi-host and dedicated-host acceptance is tracked separately. Native process attachment provides network isolation only; it does not sandbox a workload's filesystem or process view. Other relevant systems include Cilium, Calico, OpenStack Neutron, VMware NSX and AWS VPC. vNET differentiates through self-hosted VPC-like primitives, native workload attachment and a minimal Linux-first deployment model.

## 17. K18Labs ecosystem

| Project | Role |
|---|---|
| k18 | Operating system |
| relay | Connectivity |
| seal | Security |
| vNET | Virtual networking |

vNET should remain independently deployable. Future integration with k18, relay and seal must use documented interfaces rather than mandatory coupling. Porting to k18 requires equivalent kernel networking primitives and is a separate engineering effort.

## 18. Open architectural decisions

**Resolved kernel compatibility policy:** Linux 5.15 is the tested baseline for core Linux networking, IPv4/IPv6 peering, policy enforcement, namespace/veth/firewall recovery, and systemd suspend/reboot fencing. The CI-tested distribution matrix is Ubuntu 22.04/Linux 5.15, Debian 12/Linux 6.1, Ubuntu 24.04/Linux 6.8, and Debian 13/Linux 6.12. This is a tested matrix, not a claim that every kernel newer than 5.15 or every derivative distribution is compatible. Cross-process DNS ownership updates and the privileged local helper additionally require runtime `SO_PEERPIDFD` (upstream Linux 6.5 or a compatible backport); those paths fail closed when the capability is absent. The capability-dependent acceptance currently passes on Ubuntu 24.04/Linux 6.8 and Debian 13/Linux 6.12. See [implementation evidence](docs/IMPLEMENTATION_STATUS.md#linux-kernel-and-distribution-evidence).

Resolved decisions: IPv6 is implemented for the tested Linux local dataplane, peering, gateway and libvirt paths; Docker Engine networking remains IPv4-only and explicitly rejects dual-stack. Gateway TLS termination remains outside vNET; the gateway handles L4 TCP/UDP DNAT. Endpoint identity uses persistent opaque endpoint IDs, with same-name replacement creating a new ID. Enrollment uses expiring, one-time, network-scoped tokens. Remote policy leases are operator-configured, bounded to 1–86,400 seconds, and capped by the agent's configured maximum. API authorization uses scoped admin bearer credentials, with mTLS for remote administration and certificate-fingerprint-bound agent identities. Each network requires its own DNS suffix. TOML is the only declarative configuration format; schema version 1 is explicit and unversioned files remain compatible as version 1.

Controller HA remains deferred to v1.0; no multi-controller consensus strategy has been selected. Performance reference hardware and dedicated native-host measurements remain open, and physical two-host operation remains unverified. Debian 12-native package CI checks glibc symbol requirements and warning-free startup for all four production binaries. The shared QEMU acceptance harness is now built on Ubuntu 22.04/glibc 2.35, checked against that GLIBC symbol ceiling, and used across Debian 12/13 and Ubuntu 22.04/24.04 guests; run [48992282202](https://github.com/k18labs/vNET/actions/runs/48992282202) passed all eight IPv4/IPv6 guest jobs with the same artifact. Linux compatibility is limited to the tested matrix in [implementation status](docs/IMPLEMENTATION_STATUS.md#linux-kernel-and-distribution-evidence); it is not a blanket promise for every derivative or intermediate kernel. Baseline overlapping-network isolation has local acceptance; direct cross-network peering deliberately rejects overlapping subnet prefixes.

## 19. Project description

vNET is a lightweight, security-first virtual networking platform developed by K18Labs. It is designed to provide isolated, programmable and distributed virtual networks for applications, containers, virtual machines and physical infrastructure. Built in Rust, the proposed platform combines encrypted overlay networking, granular network policies, private addressing, virtual routing and declarative infrastructure management into a self-hosted networking engine designed for performance, security and simplicity.
