# vNET Docker Network Plugin Design

## Intent

Add a first-party Docker Engine network driver so containers can attach to an existing vNET network and subnet. vNET remains responsible for endpoint identity, IP allocation, routing, DNS policy and firewall enforcement. Docker remains responsible for container lifecycle and moving the workload side of the veth into its sandbox.

## Goals

- Support ordinary local Docker Engine networks on Linux through `docker network create --driver vnet --ipam-driver vnet` and `docker run --network <network>`.
- Keep vNET SQLite desired state as the authoritative endpoint/IPAM inventory. Docker address allocation must not conflict with native `vnet endpoint create` or `vnet run` endpoints.
- Attach the endpoint veth through Docker's NetworkDriver Join contract; do not trust a PID or namespace path from an untrusted CLI.
- Apply and remove endpoints through the existing per-network writer lock and reconciliation path. Partial failures must remove the exact endpoint incarnation or leave a durable cleanup record.
- Preserve default-deny policy, host-state invariance and the existing helper trust boundary.
- Exercise the implementation with Docker Engine in WSL using two containers and allowed/denied flows.

## Non-goals for the first adapter

- Docker Swarm global networks, Windows containers, Docker rootless Engine, Kubernetes, or generic CNI support.
- VM TAP attachment, multi-controller coordination, or changing Docker daemon authorization.
- Treating a container as a filesystem/process sandbox beyond Docker's own controls.
- Independently validating cross-kernel or physical multi-host WireGuard behavior; containers on one Docker Engine share a kernel.

## Approaches considered

1. **Docker Engine remote network plugin (selected):** Docker calls a standard network-driver protocol and moves the workload veth returned by `Join` into its sandbox. This gives native Docker network lifecycle and avoids accepting arbitrary container PIDs or namespace paths. It requires driver and IPAM protocol support, plus a bounded HTTP listener/socket.
2. **CNI plugin:** A standard for several Linux runtimes, but Docker Engine does not use CNI natively. It would not directly satisfy the requested Docker workflow.
3. **`vnet container attach` command:** Smaller initial surface, but users and automation must coordinate container start, namespace identity, teardown and recovery themselves; it does not make Docker lifecycle own the attachment.

## Architecture and contracts

- Implement a root-owned HTTP/JSON plugin endpoint implementing both `NetworkDriver` and `IpamDriver`. It is separate from the helper's bounded framed operator socket and uses a dedicated Docker plugin-discovery socket under `/run/docker/plugins`. The first version is local-scope only; Swarm/global scope is rejected.
- Docker network and IPAM options must name an existing vNET network and subnet. `RequestPool` returns that exact subnet. `CreateNetwork` accepts exactly one IPAM pool for one address family, checks the returned pool against vNET configuration, and rejects unexpected gateway/auxiliary reservations, multiple pools, conflicting options and unsupported dual-stack networks. Docker CIDRs never create or mutate vNET network configuration.
- Use the exact options `vnet.network` and `vnet.subnet` in both driver and IPAM options. IPAM advertises `RequiresMACAddress=true` and `RequiresRequestReplay=false`: the endpoint MAC from `RequestAddress` options is the idempotency key for a pending address lease, while the persisted vNET database remains authoritative across daemon restarts.
- The driver advertises `GwAllocChecker`. Its response skips Docker's network-wide gateway allocation for the configured family. vNET reserves the first usable address in each Docker-attached subnet as that subnet's router gateway and assigns it to router loopback. `Join` returns that gateway and a connected host route for the gateway address, which lets Docker install the default route while assigning the workload `/32` or `/128`. The router still uses a unique point-to-point `/31` or `/127` transit pair per endpoint and installs the exact workload host route. All routed traffic remains subject to vNET's default-deny forwarding and explicit gateway rules.
- Each IPAM `RequestPool` creates a distinct durable pool token because Docker supplies no stable request ID; retries with a lost response may leave an unbound token for explicit cleanup. Docker calls IPAM `ReleasePool` before the NetworkDriver `DeleteNetwork` callback, so release first verifies that no leases remain, clears that token from the Docker network mapping, then deletes the token; network deletion can then remove the mapping. `ReleasePool` is idempotent for the exact token. Multiple tokens may refer to one vNET network/subnet, but all address leases share uniqueness with native endpoint allocation. A repeated pending `RequestAddress` for the same pool and Docker endpoint MAC returns its existing lease; another MAC cannot claim it. Docker gateway allocation is skipped and auxiliary addresses are rejected. The reserved subnet gateway is unavailable to native and Docker workloads. `CreateEndpoint` atomically binds the MAC-keyed lease to the Docker `EndpointID` and creates the stable vNET endpoint before dataplane setup, verifying both the requested address and interface MAC. `DeleteEndpoint` releases it only after exact-incarnation cleanup succeeds. `ReleaseAddress` marks a bound lease for release; if cleanup is incomplete, the address remains reserved. Pending unbound leases remain reserved and operator-visible rather than silently reused. Pool/lease state is persisted in the vNET database; request replay is disabled.
- The dataplane persists an explicit `Docker` attachment kind so normal namespace reconciliation never creates a private endpoint namespace for a Docker endpoint. It creates one veth pair; its router side is moved into the private router namespace and receives the transit address and exact endpoint route. Its peer remains in the host namespace, with the matching transit `/31` or `/127`, for Docker to move into the sandbox during `Join`. The workload address is returned as `/32` or `/128`, and Docker configures that address on the moved interface; the transit prefix makes the per-endpoint router gateway directly reachable. Acceptance must verify Docker 29 applies these prefixes and routes as expected. Anti-spoof and default-deny policy use the exact vNET endpoint address. vNET never changes host forwarding or host firewall rules.
- The plugin HTTP listener is separate from the operator socket, bounds request bodies, connections and operation time, and is root-owned for local Docker daemon access. Plugin requests use Docker's trusted local daemon boundary; they cannot choose an executable, PID, namespace path, interface name, arbitrary route, database path or host sysctl. All privileged mutations go through the helper's trusted store/dataplane path with the per-network writer lock held. Driver discovery and external-connectivity callbacks are implemented explicitly; published-port callbacks return a clear unsupported error.
- `Join` returns the derived interface/gateway only while the source peer exists in the host namespace. `Leave` does not release the address or endpoint record; Docker owns sandbox teardown, after which the host peer can be retried. If Docker has moved the peer into a sandbox, the helper must not return a stale interface name or guess its location; it retains state and reports the endpoint as requiring Docker sandbox teardown before `Join` can be retried.
- vNET readiness for a Docker endpoint attests the private router interface, its endpoint route and policy, and the host peer while that peer remains in the host namespace. Once Docker moves the peer, the sandbox interface address and route are Docker-owned and are not independently attested by vNET; Docker acceptance verifies those settings and Docker remains authoritative for sandbox lifecycle.
- Docker's remote `Join` response has no DNS field. When vNET DNS is enabled, the router exposes a stable private DNS service address (`192.0.2.53` for IPv4 or `2001:db8::53` for IPv6) on its loopback and Docker clients must set `--dns` to that address. The service address is reserved from vNET subnets while DNS is enabled, and endpoint operational info reports it plus the fully qualified vNET DNS record name as `DNSName`. Docker Engine versions that surface driver operational data include it in verbose network inspection. Without vNET DNS, Docker's resolver configuration is left untouched. The listener serves private vNET records and refuses out-of-zone queries; it is not a recursive internet resolver.
- Docker network and endpoint records are keyed by Docker IDs and persisted. A Docker daemon restart must reuse those IDs and persisted mappings. Missing or ambiguous mappings fail closed; cleanup never guesses by display name. Docker's own network metadata loss or sandbox deletion can require explicit operator cleanup.

## Acceptance

- Docker protocol unit tests cover activation for both driver types, complete capabilities and gateway-allocation checks, all required and explicitly unsupported callbacks, network and pool creation/deletion, address allocation/release and durable lease binding, MAC/address mismatch, endpoint create/delete idempotence, join/leave retries, malformed requests and unknown methods.
- WSL Docker acceptance creates a single-family network from an existing vNET network/subnet, attaches two containers, verifies `/32` or `/128` workload addresses, the installed default route, transit-address reachability and per-endpoint gateway setup, configures the documented per-container DNS address when enabled, proves an allowed flow succeeds and a denied flow fails, then removes one container/network and verifies endpoint/address cleanup. It also restarts Docker and the plugin with a network present and confirms persisted IDs and leases are reused.
- Tests inject failure between allocation, veth creation, router installation and Join. Recovery must not leak an address or remove a replacement endpoint.
- Host forwarding and normalized host nftables state remain unchanged. The private router firewall stays default-deny during partial failure.
- Documentation identifies Docker Engine/Linux prerequisites, network creation options, local-only scope, lifecycle/recovery behavior, and the WSL shared-kernel limitation.

## Security and operational limits

Docker administrators already control the Engine and can request privileged containers; the plugin does not reduce that authority. It must never interpret Docker endpoint names or options as shell commands. Interface names are derived internally from validated vNET IDs. Its network-facing API is the dedicated local plugin socket, while helper mutations remain behind the existing authenticated local service. Docker's remote network protocol and plugin discovery are validated against a recorded Engine version; unsupported protocol features fail explicitly.

## Builder decisions

- Docker driver and IPAM are local-scope only for the first version.
- vNET configuration and IPAM are authoritative; Docker cannot choose addresses outside the vNET subnet.
- Exactly one IP address family is supported on a Docker network until the vNET endpoint model can hold multiple workload addresses atomically.
- Docker owns sandbox lifecycle; the helper owns vNET endpoint allocation and router-side resources.
- The helper's existing trust boundary is reused rather than exposing a raw dataplane API.

## Protocol references

The plugin follows Docker's [remote network driver protocol](https://github.com/moby/moby/blob/master/daemon/libnetwork/docs/remote.md) and its separate [IPAM driver protocol](https://github.com/moby/moby/blob/master/daemon/libnetwork/docs/ipam.md). `Join` supplies interface names for Docker to move, while pool and address reservations arrive in separate IPAM calls.

The repeatable root-only Docker acceptance is [`tests/integration/docker_plugin.sh`](../../../tests/integration/docker_plugin.sh). It creates a temporary helper/database and plugin socket, attaches BusyBox workloads, verifies private DNS using the reported endpoint FQDN, and checks an allowed TCP port and a default-denied port.
