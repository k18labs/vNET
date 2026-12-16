# vNET Docker Network Plugin Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a local Docker Engine attach containers to an existing vNET network with durable vNET-managed addresses, routing, DNS instructions, and policy enforcement.

**Architecture:** Extend the existing endpoint model with a persisted Docker attachment kind and Docker-ID mappings. Add durable IPAM pool and address lease records in the controller SQLite database, then teach the Linux dataplane to create router-side veths whose workload peers remain in the host namespace for Docker `Join`. Serve Docker's standard NetworkDriver and IpamDriver HTTP/JSON contracts on a dedicated root-only Unix socket from the privileged helper, using the existing store, publication lock, and per-network writer lock.

**Tech Stack:** Rust 2024, Tokio/Axum, SQLite/rusqlite, Linux network namespaces/veth/nftables, Docker Engine remote plugin protocol.

**Spec:** `docs/superpowers/specs/2026-12-09-vnet-docker-network-plugin-design.md`

## Global Constraints

- Linux Docker Engine only; local scope only; Docker Swarm and rootless Docker are rejected.
- A Docker network binds exactly one existing vNET network and subnet, with one IP family per Docker network.
- The exact Docker option keys are `vnet.network` and `vnet.subnet` in both network-driver and IPAM options.
- `RequestPool` returns the configured vNET subnet; Docker gateway allocation is skipped; vNET reserves the first usable address as the subnet gateway; auxiliary reservations, multiple pools, and dual-stack are rejected.
- IPAM advertises `RequiresMACAddress=true` and `RequiresRequestReplay=false`; pending allocation replay is keyed by pool and endpoint MAC, with leases persisted in vNET SQLite.
- Workload addresses use `/32` or `/128`; the veth peer has the matching point-to-point `/31` or `/127` transit address before Docker moves it into the sandbox.
- Docker IDs are opaque mapping keys; cleanup always targets exact endpoint incarnations and never display names.
- Privileged operations remain in `vnet-helper`; its Docker socket is separate from the framed operator socket and accessible only to the local root Docker daemon.
- Default-deny, anti-spoofing, per-network writer locking, and unchanged host forwarding/firewall state remain required.

## Review Focus

- A request retry after a dropped IPAM response must return the same address for the same endpoint MAC; cover in Task 2.
- Native and Docker address allocation must not race or select the same address; cover with concurrent transactions in Task 2.
- Docker endpoints must not be mistaken for namespace endpoints during ordinary reconciliation or restart recovery; cover in Tasks 1 and 3.
- A failed dataplane cleanup must keep its address reserved and avoid deleting a replacement endpoint; cover in Tasks 2, 3, and 6.
- Docker 29 must install `/32` or `/128` workload addresses while retaining the transit gateway route; prove through WSL acceptance in Task 7.

---

### Task 1: Persist endpoint attachment kind and Docker mappings

**Files:**
- Modify: `crates/core/src/lib.rs` (`Endpoint` model and serde defaults).
- Modify: `crates/controller/src/lib.rs` (schema migration, endpoint row mapping, endpoint insert/select helpers).
- Test: `crates/controller/src/lib.rs` tests for legacy rows and Docker endpoint identity.

**Interfaces:**
- Add `EndpointAttachment::{Namespace, Docker}`; `Namespace` is the serde and database default for existing records.
- Add `attachment: EndpointAttachment` to `Endpoint`.
- Add persisted Docker network and endpoint ID mappings without placing display names in the identity key. The mapping must survive the active-endpoint row moving to a removal tombstone; delete it only after exact dataplane cleanup is acknowledged, so it must not cascade on `endpoints` row deletion.

- [ ] **Step 1: Write migration and serde regression tests**
  - Verify an endpoint JSON record without `attachment` loads as `Namespace`.
  - Verify opening a pre-migration SQLite schema adds the default `namespace` value without changing endpoint IDs, addresses, or revisions.
  - Verify a Docker endpoint mapping is keyed by `(docker_network_id, docker_endpoint_id)` and returns the same vNET endpoint after reopening the database.
- [ ] **Step 2: Run the focused tests and confirm they fail**

Run: `cargo test --locked -p vnet-controller docker_endpoint_mapping -- --nocapture`

Expected: compilation or assertion failure because attachment and Docker mapping persistence do not exist.

- [ ] **Step 3: Implement backward-compatible attachment persistence**
  - Add the serde default and SQLite migration.
  - Update `Endpoint` constructors, row mappers, and selects to populate `Namespace` for existing endpoints.
  - Add a Docker-ID mapping table with foreign keys to the endpoint row and exact-ID lookup methods.
- [ ] **Step 4: Run focused tests and formatting**

Run: `cargo test --locked -p vnet-controller docker_endpoint_mapping -- --nocapture && cargo fmt --all -- --check`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/core/src/lib.rs crates/controller/src/lib.rs
git commit -m "Persist Docker endpoint attachment identity"
```

### Task 2: Add durable Docker IPAM pools and leases

**Files:**
- Modify: `crates/controller/src/lib.rs` (pool and lease tables, allocation methods, native allocator).
- Test: `crates/controller/src/lib.rs` Docker IPAM lifecycle tests.

**Interfaces:**
- Add `DockerPool { pool_id, network, subnet, family }` and `DockerAddressLease { pool_id, network, subnet, address, endpoint_mac, endpoint_id }`.
- Add `Store::request_docker_pool(network, subnet, family) -> Result<DockerPool, StoreError>`; issue a fresh opaque pool token per call because Docker supplies no stable request ID.
- Add `Store::release_docker_pool(pool_id) -> Result<(), StoreError>`; exact-token release is idempotent and refuses while leases remain.
- Docker calls IPAM `ReleasePool` before NetworkDriver `DeleteNetwork`; release clears that exact pool token from the network mapping before deleting it, then driver deletion removes the mapping after verifying no endpoints or leases remain.
- Add `Store::request_docker_address(pool_id, requested, endpoint_mac) -> Result<DockerAddressLease, StoreError>`.
- Add `Store::release_docker_address(pool_id, address) -> Result<(), StoreError>`.
- Add `Store::create_docker_endpoint(docker_network_id, docker_endpoint_id, endpoint_mac, address) -> Result<Endpoint, StoreError>`; it resolves the persisted network/subnet mapping, verifies the pending lease, binds IDs, and inserts an `EndpointAttachment::Docker` endpoint in one immediate transaction.
- Add `Store::docker_endpoint(docker_network_id, docker_endpoint_id) -> Result<Endpoint, StoreError>` and exact-incarnation begin/acknowledge removal methods.
- Make native endpoint allocation consider every unbound Docker lease inside the same `BEGIN IMMEDIATE` transaction.

- [ ] **Step 1: Write tests for pool tokens and lease retry behavior**
  - Each `request_docker_pool` returns a unique persisted token; a lost response can leave an orphan token reported for explicit cleanup.
  - Multiple tokens may refer to one subnet while sharing network-wide address uniqueness.
  - The same pool/MAC retry returns the same address.
  - A different MAC cannot take a pending address; explicit requested addresses outside the subnet or reserved router address are rejected.
  - Releasing an exact token twice is safe; releasing it with live lease state is refused.
- [ ] **Step 2: Write cross-allocator and concurrency tests**
  - Hold an unbound Docker lease and verify native endpoint allocation skips it.
  - Race native allocation and Docker `RequestAddress` against one address space; assert unique addresses after both transactions complete.
  - Reopen the database and verify pending lease state survives.
- [ ] **Step 3: Run the focused tests and confirm they fail**

Run: `cargo test --locked -p vnet-controller docker_ipam -- --nocapture`

Expected: tests fail because pool and lease methods are absent.

- [ ] **Step 4: Implement transactional pool and lease state**
  - Validate pool configuration against the current vNET network/subnet and the selected address family.
  - Persist idempotency by `(pool_id, endpoint_mac)` and enforce uniqueness by `(network, address)`.
  - Ensure native allocation queries pending Docker leases under the same immediate transaction.
  - Keep bound lease and endpoint state until exact dataplane cleanup is acknowledged.
- [ ] **Step 5: Run focused tests, full controller tests, and formatting**

Run: `cargo test --locked -p vnet-controller && cargo fmt --all -- --check`

Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/controller/src/lib.rs
git commit -m "Add durable Docker IPAM leases"
```

### Task 3: Add Docker endpoint lifecycle to the Linux dataplane

**Files:**
- Modify: `crates/dataplane/src/lib.rs` (`NetworkWriter`, Linux reconciliation, link readiness, and removal).
- Test: dataplane unit tests and a focused privileged recovery test.

**Interfaces:**
- Add `DockerJoinInfo { source_interface: String, gateway: IpAddr }`.
- Add `NetworkWriter::docker_join_info(&Endpoint) -> Result<DockerJoinInfo, DataplaneError>`.
- Add `NetworkWriter::attach_docker_endpoint(&NetworkConfig, &[Endpoint], &Endpoint) -> Result<DockerJoinInfo, DataplaneError>`; the endpoint must be `Docker`, belong to the writer's network, and occur in the supplied desired snapshot.
- Dispatch `EndpointAttachment::Namespace` through existing private namespace behavior and `EndpointAttachment::Docker` through the Docker veth path.

- [ ] **Step 1: Write tests for host-side Docker veth placement**
  - A Docker endpoint creates its router-side veth in the private router namespace and leaves the workload peer in the host namespace.
  - The router side receives the transit address and exact endpoint host route; Docker installs the router gateway route and workload /32 or /128 on the sandbox interface.
  - `docker_join_info` returns internally derived interface and gateway values, not request-supplied names.
- [ ] **Step 2: Write tests for ordinary reconciliation and teardown**
  - Reconciliation retains Docker attachment kind and does not create a private endpoint namespace or resolver file for it.
  - Endpoint policy and anti-spoof checks include its workload address.
  - Removal by exact endpoint ID deletes only the owned router veth and releases the peer even after Docker moved it into a sandbox.
- [ ] **Step 3: Run focused tests and confirm they fail**

Run: `cargo test --locked -p vnet-dataplane docker_attachment -- --nocapture`

Expected: compile/test failure because Docker-specific link handling is absent.

- [ ] **Step 4: Implement Docker-specific link handling**
  - Add the attachment branch in endpoint setup/readiness/cleanup.
  - Preserve private-router fail-closed staging and per-network writer locking.
  - Use the existing deterministic interface-name derivation and address validation.
- [ ] **Step 5: Run focused unit tests and one privileged Linux recovery test**

Run: `cargo test --locked -p vnet-dataplane docker_attachment -- --nocapture`

Expected: PASS; the privileged case must leave host forwarding and nftables unchanged.

- [ ] **Step 6: Commit**

```bash
git add crates/dataplane/src/lib.rs
git commit -m "Add Docker veth attachment lifecycle"
```

### Task 4: Serve the Docker plugin on its root-only Unix socket

**Files:**
- Modify: `crates/helper/Cargo.toml` (Tokio/Axum dependencies and Linux server features).
- Modify: `crates/helper/src/main.rs` (optional Docker listener configuration and service lifetime).
- Create: `crates/helper/src/docker.rs` (bounded Docker HTTP/JSON transport and routes).
- Modify: `deploy/systemd/vnet-helper.service`, `deploy/systemd/vnet-helper.env.example`, and helper install documentation.
- Test: helper Docker transport unit tests.

**Interfaces:**
- Add optional `--docker-socket` configuration; use `/run/docker/plugins/vnet.sock` in the systemd example.
- Add `DockerApi::router(Arc<Service>) -> axum::Router` with a maximum request body of 1 MiB, bounded concurrent requests, and a 5-second request deadline.
- Use the same root-owned helper `Store`, publication lock, and `NetworkWriter`; bind a separate root:root mode-0600 socket.
- Add `prepare_docker_socket(path) -> io::Result<tokio::net::UnixListener>` with root-owned, mode-0600 socket and stale-socket inode verification; keep `prepare_socket` and its group-writable framed protocol unchanged.

- [ ] **Step 1: Write activation and transport tests**
  - `POST /Plugin.Activate` returns exactly `NetworkDriver` and `IpamDriver` implementations.
  - Unknown routes return 404, malformed JSON returns a client error, and payloads over 1 MiB are rejected.
  - The Docker socket is root-only and stale-socket replacement follows the helper's safe inode checks.
- [ ] **Step 2: Run tests and confirm they fail**

Run: `cargo test --locked -p vnet-helper docker_api -- --nocapture`

Expected: test/module failure because the API listener is absent.

- [ ] **Step 3: Implement a separate HTTP listener in the helper process**
  - Keep the framed operator protocol and Docker HTTP socket separate.
  - Bound request bodies, accepted connections, operation time, and path handling.
  - Create/remove the discovery socket without following symlinks or replacing untrusted filesystem objects.
- [ ] **Step 4: Run helper tests and formatting**

Run: `cargo test --locked -p vnet-helper docker_api -- --nocapture && cargo fmt --all -- --check`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/helper/Cargo.toml crates/helper/src/main.rs crates/helper/src/docker.rs deploy/systemd/vnet-helper.service deploy/systemd/vnet-helper.env.example deploy/README.md
git commit -m "Add root-only Docker plugin listener"
```

### Task 5: Implement Docker network driver protocol

**Files:**
- Modify: `crates/helper/src/docker.rs` (NetworkDriver request/response types and handlers).
- Test: helper Docker protocol tests.

**Interfaces:**
- Implement `/NetworkDriver.GetCapabilities`, `/NetworkDriver.GwAllocCheck`, `/NetworkDriver.CreateNetwork`, `/NetworkDriver.DeleteNetwork`, `/NetworkDriver.CreateEndpoint`, `/NetworkDriver.EndpointOperInfo`, `/NetworkDriver.DeleteEndpoint`, `/NetworkDriver.Join`, `/NetworkDriver.Leave`, `/NetworkDriver.DiscoverNew`, `/NetworkDriver.DiscoverDelete`, `/NetworkDriver.ProgramExternalConnectivity`, and `/NetworkDriver.RevokeExternalConnectivity`.
- `GetCapabilities` returns local scope, supported connectivity scope, and `GwAllocChecker=true`.
- Discovery and external-connectivity lifecycle callbacks are explicit; published-port programming returns a typed unsupported-operation error.
- `GwAllocCheck` returns `SkipIPv4` or `SkipIPv6` for exactly the one configured family.
- `Join` returns `InterfaceName.SrcName`, `DstName="eth0"`, and the exact per-endpoint transit gateway.

- [ ] **Step 1: Add one failing contract test per route**
  - Cover valid create/delete/join/leave lifecycle and idempotent retries.
  - Reject unknown network IDs, mismatched subnet/pool/family, unsupported global scope, and endpoint addresses that do not match the durable lease.
  - Reject malformed IDs, unexpected gateway/auxiliary allocations, omitted or mismatched endpoint MAC/address, and arbitrary interface or route values.
  - Cover pool release before endpoint deletion, network deletion with live leases, and `ReleaseAddress`/`DeleteEndpoint` in either order.
- [ ] **Step 2: Run protocol tests and confirm they fail**

Run: `cargo test --locked -p vnet-helper docker_network_driver -- --nocapture`

Expected: route tests fail with 404 or missing handler results.

- [ ] **Step 3: Implement driver calls through trusted helper state**
  - Store Docker IDs and vNET mapping durably; bind a pending lease only when both MAC and requested address match.
  - Create the Docker endpoint row and reconcile its dataplane under the publication and per-network writer locks.
  - Return only internally derived interface names, addresses, gateway, and supported routes. Define retry behavior after Docker moves the peer; `Leave` never releases the endpoint or IP lease.
  - Cleanup only the matched endpoint incarnation; retain leases until dataplane removal succeeds.
- [ ] **Step 4: Run protocol tests and existing helper suites**

Run: `cargo test --locked -p vnet-helper && cargo test --locked -p vnet-helper-protocol`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/helper/src/docker.rs crates/controller/src/lib.rs crates/dataplane/src/lib.rs
git commit -m "Implement Docker network driver lifecycle"
```

### Task 6: Implement Docker IPAM protocol and cleanup recovery

**Files:**
- Modify: `crates/helper/src/docker.rs` (IpamDriver handlers and lease binding).
- Modify: `crates/helper/src/main.rs` if recovery runs at helper startup.
- Test: IPAM retries, Release ordering, and helper restart recovery.

**Interfaces:**
- Implement `/IpamDriver.GetCapabilities`, `/IpamDriver.GetDefaultAddressSpaces`, `/IpamDriver.RequestPool`, `/IpamDriver.ReleasePool`, `/IpamDriver.RequestAddress`, and `/IpamDriver.ReleaseAddress`.
- Return `RequiresMACAddress=true` and `RequiresRequestReplay=false`.
- `RequestAddress` returns an exact workload host prefix (`/32` or `/128`) while the pool remains the configured vNET subnet.

- [ ] **Step 1: Write IPAM protocol and failure-order tests**
  - Test unique pool tokens, exact-token release, orphan-token visibility, and pool state across restart.
  - Test same-MAC address retry and different-MAC conflict.
  - Test explicit requested addresses, router reservations, auxiliary reservations, invalid family, and pool/subnet mismatch.
  - Test `ReleasePool` before endpoint deletion, `DeleteNetwork` with live leases, and `ReleaseAddress` before and after `DeleteEndpoint`, including cleanup failure and retry after helper restart.
- [ ] **Step 2: Run tests and confirm they fail**

Run: `cargo test --locked -p vnet-helper docker_ipam -- --nocapture`

Expected: tests fail because IPAM routes are absent.

- [ ] **Step 3: Implement protocol handlers and startup recovery**
  - Use MAC as the stable key for pending IPAM request replay.
  - Atomically bind the pending lease to Docker NetworkID/EndpointID at CreateEndpoint.
  - Persist exact removal state; do not release a bound address until dataplane cleanup acknowledgment.
  - Refuse ambiguous stale mappings and expose operator-visible status for unbound durable leases.
- [ ] **Step 4: Run IPAM tests and migration/restart tests**

Run: `cargo test --locked -p vnet-helper docker_ipam -- --nocapture && cargo test --locked -p vnet-controller docker_ipam -- --nocapture`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/helper/src/docker.rs crates/controller/src/lib.rs
git commit -m "Implement durable Docker IPAM protocol"
```

### Task 7: Add WSL Docker acceptance

**Files:**
- Create: `tests/integration/docker_network_plugin.sh`.
- Modify: `.github/workflows/ci.yml` if a Docker-capable privileged runner is available; otherwise retain the full Docker lifecycle test as WSL-only and CI-check the protocol suite.
- Modify: `docs/IMPLEMENTATION_STATUS.md` with exact Engine versions and outcomes.

- [ ] **Step 1: Write the acceptance harness and failure cleanup**
  - Require root, Linux Docker Engine, iproute2, and nftables.
  - Snapshot host forwarding sysctls and normalized host nftables state before starting.
  - Create a vNET network/subnet with explicit allow and default-deny policies, then launch the helper's Docker plugin socket.
  - Create a Docker network using `--driver vnet --ipam-driver vnet`, both `vnet.network`/`vnet.subnet` option sets, and the configured subnet.
  - Start two containers; verify `/32` IPv4 addresses, the installed default route, router gateway reachability, DNS via explicit `--dns`, allowed HTTP success, and denied-port failure.
  - Restart the plugin and Docker with the network retained; verify the same IDs and leases remain.
  - Remove containers and the Docker network; verify exact endpoint/lease cleanup and unchanged host settings.
- [ ] **Step 2: Run the harness and confirm it fails before completion**

Run: `sudo bash tests/integration/docker_network_plugin.sh`

Expected: it fails at plugin activation or the first unsupported driver lifecycle method, with the trap removing all created Docker objects.

- [ ] **Step 3: Run the harness against Docker Engine 29.1.3 in WSL and repair failures**

Run: `sudo bash tests/integration/docker_network_plugin.sh`

Expected: PASS for allowed traffic, denial, lifecycle cleanup, restart persistence, and unchanged host forwarding/firewall state.

- [ ] **Step 4: Add package/docs and record acceptance limits**
  - Install the Docker listener configuration with the helper unit.
  - Document exact `docker network create` options, explicit per-container DNS, local-only scope, one-family limit, and shared-kernel WSL test limitation.
  - Update roadmap and implementation status; state physical multi-host and VM/TAP gaps accurately.
- [ ] **Step 5: Run focused acceptance, full CI checks, Debian package verification, and push**

Run: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && bash packaging/deb/build.sh`

Expected: PASS, followed by green GitHub Rust, Debian, and Linux-network jobs.

- [ ] **Step 6: Commit and refresh the draft PR**

```bash
git add tests/integration/docker_network_plugin.sh .github/workflows/ci.yml docs/IMPLEMENTATION_STATUS.md deploy packaging
git commit -m "Add Docker network plugin acceptance and packaging"
git push origin feature/manual-overlay-reconcile
```

## Plan Self-Review

- Spec coverage: NetworkDriver and IpamDriver contracts, options, durable leases, veth placement, default-deny policy, DNS instructions, retries, cleanup, restart, packaging, and WSL acceptance map to Tasks 1–7.
- Attachment-kind persistence is explicit so agent/local reconciliation will not route Docker endpoints through the native private-namespace path.
- Address reuse and native/Docker races are covered by immediate transaction and uniqueness tests in Task 2; external Docker ID identity is bound only in Task 5 after IPAM reservation.
- Docker 29 address-prefix and gateway behavior is tested by WSL end-to-end acceptance in Task 7 before claiming compatibility.
- Root-only socket permission, bounded request size/deadline, and error-safe cleanup are covered in Task 4 and Tasks 5–7.

