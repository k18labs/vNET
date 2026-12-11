# Libvirt VM Endpoints Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Attach local Linux system-libvirt QEMU/KVM guests to vNET as per-VM endpoints with independent TAP paths, normal endpoint policy, and safe lifecycle handling.

**Architecture:** Persist a VM attachment kind, endpoint MAC, and system-libvirt domain UUID with existing endpoint desired state. The dataplane creates one owned TAP, isolated bridge, and router-facing veth path per VM endpoint; the helper verifies domain state and ownership before attach/detach; the CLI emits host-side XML and guest static network settings.

**Tech Stack:** Rust workspace, SQLite, Linux `ip`/`nft`, root-owned Unix helper, libvirt `virsh` system connection, QEMU/KVM.

**Spec:** [2026-12-10-libvirt-vm-endpoints-design.md](../specs/2026-12-10-libvirt-vm-endpoints-design.md)

## Global Constraints

- Support local Linux hosts with system libvirt at `qemu:///system` only.
- Give every VM endpoint a dedicated TAP and bridge; do not create a shared guest L2 segment.
- Preserve the endpoint's per-interface L3 policy and anti-spoof enforcement.
- Require a libvirt domain UUID and refuse detach if the domain is active or references the endpoint TAP/MAC pair.
- Print guest static IP, subnet gateway, DNS address/domain, and unmanaged libvirt XML; do not configure guest OS networking.
- Never delete TAP, bridge, or veth objects without matching vNET ownership and topology evidence.
- Keep current namespace and Docker endpoint serialization and behavior backward-compatible.
- Reject assignment of VM TAP endpoints to remote agents until they can enforce the same TAP ownership and readiness checks.
- Reserve a VM MAC against both active Docker allocations and pending endpoint/network cleanup tombstones until exact cleanup acknowledgment.
- Route VM endpoint cleanup through libvirt lifecycle checks: helper reconciliation guards pending removals, while the generic local agent and CLI direct-reconcile fallback reject VM snapshots instead of bypassing the helper.

## Review Focus

- Existing or foreign TAP/bridge name collisions must fail without mutating the device. Test with matching names but wrong ownership alias or bridge ports.
- Active or foreign libvirt domains must not allow detach. Test `qemu:///system` state and interface references, including command errors and malformed output.
- Interrupted partial setup must either repair an entirely owned topology or fail closed on mixed/foreign topology. Inject failures after TAP, bridge, and veth creation.
- MAC/IP spoofing at the guest TAP must be rejected. Test wrong source MAC, IPv4 and IPv6 addresses, and allowed source.
- Duplicate `(domain UUID, MAC)`, `(network, MAC)`, or `(network, endpoint name)` must be rejected transactionally without leaking the address reservation or TAP; one VM domain may have distinct endpoint MACs.

---

### Task 1: Persist VM endpoint identity

**Files:**
- Modify: `crates/core/src/lib.rs`
- Modify: `crates/controller/src/lib.rs`
- Modify: `crates/dataplane/src/lib.rs`
- Modify: `crates/dataplane/src/gateway.rs`
- Modify: `crates/dataplane/src/tests/dns_process.rs`
- Modify: `crates/helper/src/run.rs`
- Modify: `crates/api/src/lib.rs`
- Test: `crates/controller/src/lib.rs` unit tests
- Test: `crates/api/src/lib.rs` API tests

**Interfaces:**
- Add `EndpointAttachment::VmTap` serialized as `vm_tap`.
- Extend `Endpoint` with optional MAC and optional libvirt domain UUID metadata; old rows and serialized endpoints default both to `None`.
- Add `Store::create_vm_endpoint(&self, network: &str, subnet: &str, name: &str, domain_uuid: &str, mac: &str, requested_address: Option<IpAddr>) -> Result<Endpoint, StoreError>`. A domain may own multiple endpoints with distinct MACs; enforce uniqueness for `(network, MAC)` and `(domain UUID, MAC)`. Repeat calls with the same `(network, subnet, name, domain_uuid, mac, requested_address)` return the existing endpoint; any of those values changing for the same endpoint name conflicts.

- [x] **Step 1: Write failing migration and create tests**

Test that an existing schema database upgrades with prior endpoints still `namespace` and empty VM metadata; test that VM endpoints persist/reopen with selected UUID/MAC/address; test same domain with distinct MACs succeeds, duplicate `(domain UUID, MAC)`, duplicate `(network, MAC)`, and identity retry with changed subnet fail without consuming an address. Test MAC conflicts in both Docker/VM allocation orders; pending endpoint and network cleanup tombstones block reuse until exact cleanup acknowledgment, then permit reuse. Test remote agent assignment of a VM endpoint is rejected and leaves assignment state unchanged, with the API returning HTTP 409.

- [x] **Step 2: Run the focused tests and confirm they fail for missing VM metadata/creation**

Run: `cargo test --locked -p vnet-controller vm_endpoint -- --nocapture`

- [x] **Step 3: Implement the enum, endpoint metadata, schema migration, and transactional VM endpoint creation**

Use `(domain UUID, MAC)` as the stable VM NIC identity and enforce MAC uniqueness within a vNET network across VM endpoints and Docker IPAM leases. Keep endpoint and network cleanup tombstones reserved until exact cleanup acknowledgment. Preserve existing namespace/Docker constructors with empty optional metadata. Reject remote agent assignment of `VmTap`. Add a temporary explicit fail-closed `VmTap` dataplane arm; Task 2 replaces it with the real implementation.

- [x] **Step 4: Run the focused controller and core tests**

Run: `cargo test --locked -p vnet-controller && cargo test --locked -p vnet-core && cargo test --locked --workspace`

- [x] **Step 5: Commit the endpoint persistence change**

### Task 2: Create and reconcile owned per-VM TAP paths

**Files:**
- Modify: `crates/dataplane/src/lib.rs`
- Create: `crates/dataplane/src/vm_tap.rs`
- Test: `crates/dataplane/src/vm_tap.rs` unit tests
- Test: `crates/dataplane/tests/vm_tap.rs` privileged link/policy acceptance

**Interfaces:**
- Add `NetworkWriter::vm_tap_info(&self, config: &NetworkConfig, endpoint: &Endpoint) -> Result<VmTapInfo, DataplaneError>` to derive and verify attachment information while the caller holds the network writer lock.
- Add `NetworkWriter::vm_tap_name(&self, endpoint: &Endpoint) -> Result<String, DataplaneError>` to derive the expected owned TAP name while holding the writer lock, even when the dataplane is not ready; lifecycle guards need this to inspect libvirt references before cleanup.
- Internal setup signature: `ensure_vm_tap_endpoint(config: &NetworkConfig, endpoint: &Endpoint) -> Result<(), DataplaneError>`; cleanup signature: `remove_vm_tap_endpoint(endpoint: &Endpoint) -> Result<(), DataplaneError>`.
- `VmTapInfo` contains `tap_name: String`, `address: IpAddr`, `prefix_length: u8`, `gateway: IpAddr`, `dns_address: Option<IpAddr>`, and `dns_domain: Option<String>`.
- Use a TAP, a one-VM bridge, and a veth pair; the bridge may contain only the owned TAP and owned veth host peer. The router veth gets a unique transit address and the existing `/32` or `/128` guest route.
- Add an ingress anti-spoof rule for the VM router interface that allows only the persisted Ethernet source MAC, endpoint IPv4/IPv6 address, and documented link-local/ND exceptions.

- [x] **Step 1: Write failing tests for names, ownership, isolated bridge membership, and spoof filters**

Cover deterministic short interface names; foreign TAP and bridge rejection; exact bridge-port membership; allowed MAC/IP; denied forged MAC, IPv4, and IPv6; and restart repair of an owned partial path.

- [x] **Step 2: Run focused tests and confirm the VM TAP path is unsupported**

Run: `cargo test --locked -p vnet-dataplane vm_tap -- --nocapture`

- [x] **Step 3: Implement ownership-checked TAP, bridge, and veth setup/cleanup**

Place VM link operations in `vm_tap.rs`. Route router-side traffic through existing firewall policy; update `lib.rs` endpoint dispatch, readiness, DNS/gateway route selection, endpoint cleanup, and crash recovery for `VmTap`.

- [x] **Step 4: Run focused dataplane tests and the privileged VM link acceptance**

Run: `cargo test --locked -p vnet-dataplane vm_tap -- --nocapture && sudo cargo test --locked -p vnet-dataplane --test vm_tap -- --test-threads=1`

Expected: owned endpoint forwarding links are ready; foreign or mixed ownership is rejected; spoofed MAC/IP traffic is denied; teardown removes only owned links.

- [x] **Step 5: Commit the dataplane attachment**

Task 2 commits: `60f0e77`, `0ab60b0`, `a705b3f`, `84b34fd`, `521e928`. Independent review verified fixes for routine reconciliation with a busy guest TAP, busy-detach preflight, CI Clippy compatibility, and deterministic TAP-name lookup for incomplete paths. Linux unit/privileged TAP acceptance, workspace tests, Clippy 1.100, and formatting passed.

### Task 3: Add helper operations and libvirt lifecycle guards

**Files:**
- Modify: `crates/helper-protocol/src/lib.rs`
- Modify: `crates/helper/src/main.rs`
- Create: `crates/helper/src/linux/libvirt_vm.rs`
- Modify: `crates/cli/src/helper_client.rs`
- Modify: `crates/cli/src/main.rs`
- Modify: `crates/agent/src/lib.rs`
- Test: `crates/helper/src/linux/libvirt_vm.rs` unit tests and helper integration tests

**Interfaces:**
- Add bounded `VmAttach { network, subnet, endpoint, domain_uuid, mac, requested_address }` and `VmDetach { network, endpoint, domain_uuid }` helper operations. Detach checks the endpoint TAP/MAC pair and vNET VM operations are serialized; document that operators must not race them with external libvirt start/stop or interface-edit operations.
- Add `HelperClient::vm_attach(request: VmAttach) -> Result<VmEndpointReceipt, HelperClientError>` and `HelperClient::vm_detach(request: VmDetach) -> Result<Receipt, HelperClientError>`.
- Consume Task 1's `Store::create_vm_endpoint`, Task 2's `NetworkWriter::vm_tap_info`, and `NetworkWriter::vm_tap_name` after applying desired state under the network writer and publication locks; copy verified attachment fields into `Receipt.vm_endpoint` and use the derived name for libvirt lifecycle checks even if a path is partially missing.
- Add `LibvirtDomainState { active: bool, interfaces: Vec<LibvirtInterface> }`, with `LibvirtInterface { tap_name: Option<String>, mac: Option<String> }`.
- Add `inspect_system_domain(domain_uuid: &str) -> Result<LibvirtDomainState, VmAttachError>` using argument-vector calls to `/usr/bin/virsh -c qemu:///system`; never use a shell. Validate UUIDs as hexadecimal `8-4-4-4-12` syntax before invoking libvirt.
- Bound combined virsh stdout/stderr to 1 MiB while collecting output; reject oversized results before XML parsing.
- Extend `Receipt` with `#[serde(default, skip_serializing_if = "Option::is_none")] vm_endpoint: Option<VmEndpointReceipt>`. `VmEndpointReceipt` contains `tap_name`, `address`, `prefix_length`, `gateway`, optional `dns_address`, and optional `dns_domain`; non-VM receipts serialize as before.
- Attach requires an existing inactive domain and rejects a MAC already assigned to one of its interfaces; it records the UUID with desired endpoint state. Detach requires the same UUID, an inactive domain, and no configured domain interface referencing the endpoint's TAP/MAC pair.
- Preflight every VM endpoint in pending helper reconciliation tombstones and removed-network snapshots before dataplane cleanup; reject active domains or any interface reference and leave cleanup unacknowledged. A definitively absent domain may be cleaned; unknown virsh errors or malformed output fail closed.
- The CLI's direct reconciliation fallback and the generic local `Agent` must reject VM endpoint snapshots before any dataplane call, since only the helper enforces the libvirt lifecycle. VM cleanup must not become a generic fallback when the helper is unavailable.

- [x] **Step 1: Write failing protocol validation and virsh output tests**

Cover invalid UUID/MAC/network/name/address, bounded request frame, active/inactive/unknown domain states, matching/foreign TAP/MAC references, virsh unavailable/failure, malformed and oversized output. Test multiple endpoints on one domain with distinct MACs. Verify helper generic reconciliation refuses VM endpoint and network tombstone cleanup while a domain is active or its XML still references the TAP/MAC, and does not acknowledge cleanup. Verify CLI direct fallback rejects VM removals and local Agent makes no dataplane calls for VM snapshots. Use an injected command runner for deterministic tests.

- [x] **Step 2: Run focused protocol and helper tests to verify missing operations fail**

Run: `cargo test --locked -p vnet-helper-protocol && cargo test --locked -p vnet-helper libvirt_vm -- --nocapture`

- [x] **Step 3: Implement helper authorization, system-libvirt inspection, and attach/detach lifecycle**

Restrict the operations to the configured allowlisted local UID in the host network namespace. Reconcile only local networks; reject remote-owned state. Make attach idempotent for the same domain/name/MAC and reject identity changes until detach.

- [x] **Step 4: Run focused helper and protocol tests**

Run: `cargo test --locked -p vnet-helper-protocol && cargo test --locked -p vnet-helper`

- [x] **Step 5: Commit helper lifecycle operations**

Task 3 commits: `a8492d2`, `e49562e`. Independent review verified generic cleanup lifecycle guards and clean failure behavior before changes, then approved both output-bound and direct-run rollback fixes. The Linux workspace suite, privileged helper and direct-fallback regressions, formatting and Clippy 1.100 passed. Real libvirt/QEMU acceptance is scheduled for Task 5.

### Task 4: Add `vnet vm attach` and `vnet vm detach`

**Files:**
- Modify: `crates/cli/src/main.rs`
- Modify: `crates/cli/src/helper_client.rs`
- Test: `crates/cli/tests/vm_endpoint.rs`

**Interfaces:**
- Add `vnet vm attach --domain UUID --network NAME --subnet NAME --name NAME --mac ADDRESS [--address IP] [--format text|json]`.
- Add `vnet vm detach --domain UUID --network NAME --name NAME`.
- Successful attach prints endpoint details, guest static network settings, and an XML stanza with `type='ethernet'`, fixed MAC, target device, and `managed='no'`.

- [x] **Step 1: Write CLI tests for JSON/text output, XML escaping/format, helper failures, and no direct fallback**

Assert the generated XML references the deterministic owned TAP and exact MAC, and guest settings include the assigned address, subnet gateway, DNS address, and domain.

- [x] **Step 2: Run CLI VM tests and confirm the subcommand is unavailable**

Run: `cargo test --locked -p vnet-cli --test vm_endpoint`

- [x] **Step 3: Implement command parsing, typed helper calls, and output**

Send all privileged operations through the helper; do not add a root direct-dataplane fallback for VM operations.

- [x] **Step 4: Run CLI VM tests and all affected crate tests**

Run: `cargo test --locked -p vnet-cli --test vm_endpoint && cargo test --locked -p vnet-cli`

- [x] **Step 5: Commit the CLI interface**

Task 4 commit: `841599f`. Seven CLI integration tests cover typed helper messages, JSON/text output, exact MAC/TAP XML, XML escaping, IPv6, optional DNS, helper errors, and missing-helper behavior including root. CLI tests, workspace tests, Clippy, and formatting passed.

### Task 5: Document and verify libvirt/QEMU acceptance

**Files:**
- Create: `docs/libvirt-vm-endpoints.md`
- Modify: `docs/API.md`
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Modify: `.github/workflows/ci.yml`
- Create: `tests/integration/libvirt_vm.sh`

**Interfaces:**
- Document system libvirt only, domain UUID binding, TAP XML, static guest settings, helper permissions, and attach-before-start/detach-after-stop order.
- Add a privileged CI acceptance covering a libvirt domain and QEMU guest with allowed/denied traffic, DNS, active-detach rejection, restart recovery, and cleanup.

- [x] **Step 1: Write the integration harness and verify the missing behavior is exposed**

Use a disposable system libvirt domain and a minimal guest image available in CI; ensure cleanup removes only the test domain and vNET-owned resources.

- [x] **Step 2: Install required CI packages and run the harness locally in WSL or Docker**

Required tools: `libvirt-daemon-system`, `libvirt-clients`, `qemu-system-x86`, `iproute2`, `nftables`, and `conntrack`. Verify QEMU/KVM availability; if WSL lacks `/dev/kvm`, run QEMU TCG for the acceptance fixture.

- [x] **Step 3: Add the acceptance to privileged Linux CI and document verified platform limits**

- [x] **Step 4: Run formatting, Clippy, focused tests, and the full Linux integration suite**

Run: `cargo fmt --all -- --check && cargo clippy --locked --workspace --all-targets -- -D warnings && cargo test --locked --workspace`

- [x] **Step 5: Commit and push, then verify all PR checks**

Run: `gh pr checks 1`

Local verification passed for separate IPv4 and IPv6 guests on QEMU TCG and KVM, the locked Rust workspace, Clippy, formatting, and all 17 existing Linux network CI exercises. Hosted CI on `6003493` passed `libvirt-vm`, `linux-network`, `package-deb`, `rust`, CodeQL analysis, and the code-scanning check.
