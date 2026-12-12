# Overlay Reconcile CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an operator apply the active, identity-authorized WireGuard peers to a vNET network's private router namespace with a repeatable `vnet overlay reconcile` command.

**Architecture:** Reuse `IdentityStore::overlay_config` and the existing `vnet-overlay` Linux reconciler. Expose the deterministic router namespace name from `vnet-dataplane`; place the WireGuard interface and routes in that router namespace while retaining the UDP socket in the root namespace. Require an explicit local tunnel address separate from peer-owned prefixes, and read the private key only from a protected regular file.

**Tech Stack:** Rust workspace, Clap, SQLite identity store, `iproute2`, `wg`, existing vNET Linux namespace dataplane.

**Spec:** `DESIGN.md` sections 6.2, 10, 11, 13, and roadmap v0.3; `docs/IMPLEMENTATION_STATUS.md` describes the current gap.

## Global Constraints

- The project license is Apache-2.0.
- Local networking operations require Linux and `CAP_NET_ADMIN`/network namespace privileges.
- WireGuard peer prefixes come only from active identity authorization; keys alone do not authorize a peer.
- Keep each network's WireGuard interface and routes inside its private router namespace; keep the underlay UDP socket in the root namespace.
- Do not add plaintext fallback or broaden host forwarding.
- Private key files must be regular, non-symlink files with owner-only permissions on Unix; never pass key material as a command-line argument or write it to a temporary file.
- No new crate is needed unless the existing workspace cannot provide the required functionality.

## Review Focus

- Invalid, missing, symlinked, oversized, or group/world-readable private-key files are rejected before invoking `wg`.
- A network not present in the local controller database is rejected before kernel changes.
- A local identity that is inactive, absent from the requested network, or paired with the wrong private key is rejected before kernel changes.
- A local tunnel address that is unspecified, multicast, or a default route is rejected; multiple explicit addresses remain supported.
- Repeated reconciliation removes stale authorized peers/routes and preserves isolation between overlapping networks.
- A same-name interface already present in the host namespace is rejected and left untouched rather than being adopted or moved into a tenant router.

## File Structure

- Modify `crates/dataplane/src/lib.rs` to expose the stable private router namespace name on Linux, where the existing SHA-256 naming implementation is compiled.
- Modify `crates/identity/src/lib.rs` to build peer configuration with an explicit local tunnel address rather than treating the local node's authorized peer prefixes as interface addresses.
- Modify `crates/cli/Cargo.toml`, `Cargo.lock`, and `crates/cli/src/main.rs` for the overlay command, secure key loading, config construction, and command tests.
- Add a privileged CLI integration test that uses two identity stores and router namespaces to verify encrypted traffic.
- Update `README.md` and `docs/IMPLEMENTATION_STATUS.md` with the manual workflow and its current limits.

## Tasks

### Task 1: Expose the private router namespace name

**Files:**
- Modify: `crates/dataplane/src/lib.rs`
- Test: `crates/dataplane/src/lib.rs`

**Interfaces:**
- Produce Linux-only `pub fn router_namespace_name(network: &str) -> String` using the same stable SHA-256-derived naming function already used by dataplane reconciliation.
- Keep the returned namespace name unchanged for every existing network so this is compatible with already-created namespaces.

- [x] Add a test asserting the public helper returns the existing `vnet-r-<16 lowercase hex digits>` format, is stable for repeated calls, and differs for distinct network names.
- [x] Run `cargo test -p vnet-dataplane router_namespace_name` and confirm it fails because the helper is not exported.
- [x] Implement and export the helper without changing the hash input or output format used by current router creation.
- [x] Run the targeted test, `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets -- -D warnings`.
- [x] Commit the helper and test.

### Task 2: Add repeatable operator overlay reconciliation

**Files:**
- Modify: `crates/identity/src/lib.rs`
- Modify: `crates/cli/Cargo.toml`
- Modify: `Cargo.lock`
- Modify: `crates/cli/src/main.rs`
- Modify: `crates/overlay/src/backend.rs`
- Create: `crates/cli/tests/overlay_connectivity.rs`
- Modify: `README.md`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

**Interfaces:**
- Add `vnet overlay reconcile --network <name> --identity <node-id> --private-key-file <path> --address <cidr>... --listen-port <port> [--interface <name>]`.
- Derive the local identity DB path from `--db` using the same `.identity.db` extension as `vnetd`.
- In the Linux-only command implementation, use `vnet_dataplane::router_namespace_name(network)`, `OverlayContext` route table 254, and `SocketNamespace::Root`; keep a non-Linux command path that returns the existing unsupported-platform error without referencing the Linux-only helper.
- Build peer state with `IdentityStore::overlay_config` using explicit local tunnel addresses; do not infer local tunnel addresses from the prefixes authorized for the local peer.
- Keep `network` in the command, controller DB, and identity DB as the same network scope.

- [x] Add an identity-store test proving `overlay_config` uses the explicit local tunnel address while the local peer's authorized prefix remains peer-routing authorization.
- [x] Add CLI tests proving invalid/symlink/insecure key files are rejected and a protected canonical key file is accepted.
- [x] Add an ignored, root-only integration test creating two router namespaces and identity stores; configure their peer endpoints, reconcile both sides, ping each other's explicit tunnel address, then reconcile again to prove idempotence.
- [x] Extend the privileged integration coverage to prove a preexisting same-name root interface is rejected without modifying or moving that interface.
- [x] Run the new tests first and confirm they fail for the expected missing command/helper behavior.
- [x] Implement secure key loading with `O_NOFOLLOW` on Unix, regular-file and size checks, Unix mode `0600` or stricter, and canonical WireGuard key validation. Never put key bytes in argv, logs, or temporary files.
- [x] Implement the Clap command. Validate the controller network exists, identity membership/key matches, listen port is nonzero, and every explicit tunnel address passes `OverlayConfig::with_local_addresses` validation before touching the kernel.
- [x] Reconcile using the existing Linux backend inside the network's private router namespace and root underlay socket namespace; reject a same-name root interface that is not already in the target namespace rather than adopting it.
- [x] Document endpoint setup and the manual invocation; state that the command does not add automatic controller-to-agent propagation.
- [x] Run targeted tests, the privileged integration test, full `cargo test --workspace`, formatting, Clippy, and `git diff --check`.
- [x] Commit the CLI, tests, and docs.

## Completion Criteria

`vnet overlay reconcile` applies only active identity-authorized peers in the correct tenant router namespace; private key material stays protected; a two-namespace encrypted traffic test passes; repeated runs converge; docs accurately describe manual operation; all CI checks pass.
