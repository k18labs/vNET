# Cross-Process DNS Control Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let CLI and `vnet-agent` update one network-scoped DNS listener through a local acknowledged control channel instead of trying to bind port 53 twice.

**Architecture:** Keep one UDP/TCP DNS owner in the router namespace and expose a root-owned Unix stream socket for replacement and stop requests. The owner validates a bounded versioned registry snapshot, swaps it atomically, and acknowledges only after it is active. Reconciliation waits for that acknowledgment while router forwarding is disabled. The existing network writer lock serializes discovery, startup and updates.

**Tech Stack:** Rust workspace, `vnet-dns` registry, Tokio DNS server, Linux Unix-domain sockets, root-owned `/run` runtime state, existing namespace integration tests.

**Design:** `docs/superpowers/designs/2026-12-09-cross-process-dns-control.md`.

**Spec:** `DESIGN.md` sections 4.4, 6.4, 11.2, 11.3, 13; `docs/IMPLEMENTATION_STATUS.md` DNS and agent behavior.

## Global Constraints

- The project license is Apache-2.0.
- There is one DNS listener per network router namespace; never start a second owner when an existing owner does not respond.
- Registry replacement must be validated and acknowledged before forwarding is enabled.
- Malformed, oversized, wrong-network, and untrusted requests fail closed without changing the previous registry. An owner rejection also preserves it. A timeout fails closed but may have an indeterminate application outcome; the next reconcile resends the complete idempotent snapshot.
- Runtime sockets and locks live in a root-owned directory with restrictive permissions and safe stale-socket handling.
- The owner proves its pinned router namespace device/inode; a same-name replacement namespace cannot inherit an old listener.
- Every accepted Unix connection requires UID 0 and the host root network namespace. This blocks a UID-0 workload inside an endpoint namespace from controlling DNS despite its shared host filesystem.
- Cross-process peer verification requires `SO_PEERPIDFD` (Linux 6.5 or a compatible backport); `vnet doctor` must report runtime support.
- Preserve existing UDP/TCP A/AAAA, no-forwarding, network-scope, and query-limit behavior.

## Review Focus

- Two processes racing to start/reconcile one network produce one DNS owner and one shared registry.
- A second-process update changes answers observed through the existing DNS socket before acknowledgment.
- Wrong network, unsupported protocol version, malformed JSON and oversized requests cannot alter the live registry.
- A stop request removes the listener owned by another process; repeated stop remains safe.
- Owner crash leaves a safely recoverable stale socket; an active but unresponsive owner is never replaced blindly.
- A responsive owner pinned to a deleted/replaced router namespace is stopped before a new owner starts for the current namespace.
- A root-UID process in an endpoint namespace cannot update or stop the DNS owner.
- `vnet doctor` reports whether cross-process DNS peer verification is supported by the running kernel.
- DNS validation and the complete registry build happen before dataplane mutation.
- A rejected control-channel update keeps forwarding disabled and leaves the previous registry intact. A timed-out request keeps forwarding disabled; the owner may already have applied it, and a later full replacement converges state.

## File Structure

- Modify `crates/dns/src/lib.rs` and `crates/dns/Cargo.toml` for validated serializable registry snapshots and versioned control request/response types.
- Modify `crates/dataplane/src/lib.rs` and add `crates/dataplane/src/dns_control.rs` for socket ownership, request handling, startup/stop coordination and reconcile integration.
- Add registry protocol tests in `crates/dns/src/lib.rs` and privileged cross-process tests in `crates/dataplane/src/lib.rs` or `crates/cli/tests`.
- Update `docs/IMPLEMENTATION_STATUS.md` with cross-process ownership and verified behavior.
- Update `vnet doctor` in `crates/dataplane/src/lib.rs` with an `SO_PEERPIDFD` runtime feature diagnostic.

## Task 1: Add validated DNS snapshot and control messages

**Files:**
- Modify: `crates/dns/Cargo.toml`
- Modify: `crates/dns/src/lib.rs`

**Interfaces:** Add public `RegistrySnapshot`, `DnsControlRequest`, and `DnsControlResponse` types. Snapshot reconstruction must call existing `Fqdn`, `EndpointRecord`, and `Registry` validation APIs; do not deserialize directly into internal maps.

- [ ] Add round-trip and rejection tests for invalid names, duplicate IDs/addresses, wrong network scope and unsupported protocol versions.
- [ ] Run focused tests and confirm invalid snapshots are rejected before touching a live registry.
- [ ] Implement versioned snapshot/request/response serde types and validated `Registry::from_snapshot` / snapshot export.
- [ ] Run DNS crate tests and commit as `feat(dns): add validated registry control messages`.

## Task 2: Implement trusted Unix socket control transport

**Files:**
- Create: `crates/dataplane/src/dns_control.rs`
- Modify: `crates/dataplane/src/lib.rs`

**Interfaces:** Provide bounded length-prefixed JSON send/serve helpers, per-network stable hashed socket path, strict root-owned runtime directory/socket checks, stale socket detection, and applied/stopped acknowledgements. Use a one MiB request cap. Preserve one request per connection and reject trailing or malformed bytes. The handshake reports the owner's pinned router namespace device/inode so clients can compare it with the live namespace before sending a registry. Check `SO_PEERCRED` and require UID 0 plus a host-root network-namespace peer.

- [ ] Add transport tests for request size, malformed frame, response IDs, unsafe path/file type and stale socket recovery.
- [ ] Run focused tests against the current transport absence and verify each invalid frame/path is rejected.
- [ ] Implement server/client helpers and bind the control socket in the same router-pinned DNS owner thread.
- [ ] Ensure an update acknowledges only after validated registry replacement and a stop acknowledges only after DNS listener shutdown and socket removal.
- [ ] Run DNS/dataplane unit checks and commit as `feat(dataplane): add local DNS control socket`.

## Task 3: Coordinate dataplane reconciles and verify cross-process updates

**Files:**
- Modify: `crates/dataplane/src/lib.rs`
- Test: `crates/dataplane/src/lib.rs` or `crates/cli/tests`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

**Interfaces:** `reconcile_dns` consumes a fully validated `RegistrySnapshot`; it updates a same-process owner directly, otherwise sends an acknowledged request to the existing owner, or starts exactly one owner when no live socket exists. It compares the owner's pinned namespace inode with the current router; a mismatch requires an acknowledged stop before starting the new owner. DNS-disabled revisions send acknowledged stop. The existing per-network writer lock serializes owner startup and updates.

- [ ] Add a multi-process privileged regression: child process starts the owner, parent process replaces records and receives acknowledgment, DNS queries observe the replacement, then parent stops the owner and verifies the child exits.
- [ ] Add simultaneous startup coverage or a deterministic lock-serialized equivalent proving only one listener binds.
- [ ] Verify an owner timeout or rejected update keeps forwarding off and never starts a second listener; verify a later complete replacement converges after an indeterminate timeout.
- [ ] Verify a responsive owner pinned to an old namespace is stopped before a replacement namespace starts serving DNS.
- [ ] Probe `SO_PEERPIDFD` at runtime and report missing support in `vnet doctor` without weakening socket authentication.
- [ ] Run focused DNS/dataplane tests, all workspace tests, privileged integrations, formatting and Clippy.
- [ ] Update implementation status and commit as `fix(dataplane): coordinate DNS updates across processes`.

## Completion

- [ ] Independently review message validation, filesystem trust, startup races, stop behavior and forwarding order.
- [ ] Push the branch and confirm hosted CI passes.
