# Ingress Exposure Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Publish explicitly configured TCP or UDP ports through the existing Linux gateway to a named vNET endpoint.

**Architecture:** Add ingress rules to `GatewaySpec`, validate them with the network config, and compile them into the gateway's existing nftables transaction. CLI operations update the revisioned `NetworkConfig`; the existing API and SDK carry the same resource. Linux reconciliation remains fail-closed and reports gateway readiness from the observed nftables state.

**Tech Stack:** Rust, Serde, Clap, SQLite revisioned store, Linux network namespaces, nftables, WireGuard-independent gateway forwarding.

**Spec:** [DESIGN.md](../../../DESIGN.md) §§6.4, 8, 10, 11, 13; [Ingress Exposure Design](../designs/2026-12-09-ingress-exposure.md)

## Global Constraints

- “No public listener or outbound internet access is enabled implicitly.”
- “`expose` must require explicit gateway selection or an unambiguous configured gateway and authorization; port 443 does not automatically imply TLS termination.”
- “Configuration must reject unknown security-sensitive fields, invalid CIDRs, missing references and ambiguous policies.”
- “Default deny; explicit deny takes precedence over allow.”
- Only an address assigned to the configured uplink may be exposed; no wildcard address is inferred.
- The external address must use the network's IP family and the target endpoint's family.
- Do not add source NAT for ingress or TLS termination.
- Ingress has an explicit gateway node owner. Only that node receives/reconciles gateway state, and targets must be assigned to that node until cross-node gateway routing is implemented.

## Review Focus

- A configured endpoint is absent or being deleted: do not leave stale DNAT; keep readiness degraded until the endpoint exists again.
- The bind address is missing from or removed from the uplink: reject reconciliation before enabling forwarding.
- Two rules collide on address, protocol, and external port: reject the config before applying it.
- An exposure is added while network policy rules exist: deny-before-allow ordering for those rules must remain unchanged.
- A rule changes while old conntrack state exists: new requests follow current policy; removal must not create an unrestricted return path.

---

### Task 1: Core ingress configuration

**Files:**
- Modify: `crates/core/src/lib.rs`
- Modify: `crates/cli/src/main.rs`, `crates/dataplane/src/gateway.rs`, `crates/agent/src/lib.rs`, `crates/sdk/tests/error_contract.rs`, `crates/sdk/tests/identity_contract.rs`, `crates/sdk/tests/network_contract.rs`, `crates/sdk/tests/route_policy_contract.rs` (update existing `GatewaySpec` literals for the new field)
- Test: `crates/core/src/lib.rs`

**Interfaces:**
- Produce `IngressRuleSpec { endpoint: String, external_address: IpAddr, protocol: Protocol, external_port: u16, target_port: u16 }`.
- Add `#[serde(default)] pub ingress: Vec<IngressRuleSpec>` to `GatewaySpec` so old schema-version-1 files deserialize unchanged.
- `validate_config(&NetworkConfig)` rejects ingress on a disabled gateway, invalid endpoint names, non-unicast bind addresses, external addresses outside the network's IP family, `Protocol::Any`/`Icmp`, duplicate `(external_address, protocol, external_port)` tuples, and ingress settings without an enabled gateway and uplink.

- [ ] Add tests for valid IPv4/IPv6 TCP/UDP rules, omitted legacy `ingress`, both cross-family address mismatch directions, duplicate tuple rejection, zero ports, invalid protocol/address/name, and disabled gateway rejection.
- [ ] Run `cargo test --locked -p vnet-core` and confirm the new invalid cases fail before implementation.
- [ ] Implement the config type and validation without changing existing egress rules.
- [ ] Run `cargo test --locked -p vnet-core` and `cargo fmt --all -- --check`.
- [ ] Commit the core schema and validation.

### Task 2: Linux gateway DNAT and readiness

**Files:**
- Modify: `crates/dataplane/src/gateway.rs`, `crates/dataplane/src/lib.rs`
- Test: `crates/dataplane/src/gateway.rs`

**Interfaces:**
- `gateway::build(config, endpoints)` resolves each ingress `endpoint` by the network-scoped endpoint name and includes the endpoint address/interface in the plan. A present target with a different IP family is a configuration error; an absent target is tracked as unresolved.
- `gateway::attest(router, network, plan)` verifies every external address is assigned to the configured uplink, in addition to existing link and family checks.
- `gateway::append_nft(...)` emits a destination-NAT prerouting rule, a tuple-scoped new-flow forward rule guarded by conntrack DNAT status, and matching established/related return rules. It emits no masquerade rule for ingress.
- `gateway::reconcile_endpoint_routes(...)` installs a default route only for the address family needed by an active ingress or egress rule; firewall policy still denies unrelated new outbound flows.
- `gateway::ready(...)` compares all ingress comments, returns false for unresolved configured targets, and detects missing or extra rules.

- [x] Test generated IPv4 and IPv6 DNAT, TCP and UDP target-port translation, the conntrack DNAT guard, tuple-scoped return rules, and absence of source NAT.
- [x] Test uplink address mismatch, absent endpoint, stale rule, unchanged deny-before-allow ordering, and exact family-scoped endpoint default routes for ingress replies.
- [x] Run focused dataplane gateway tests to confirm failures before implementation.
- [x] Implement plan generation, exact uplink-address attestation, nftables generation, and readiness comparison.
- [x] Run `cargo test --locked -p vnet-dataplane`.
- [x] Commit dataplane ingress enforcement.

### Task 3: Gateway ownership, revisioned CLI exposure operations, and authority projection

**Files:**
- Modify: `crates/cli/src/main.rs`
- Modify: `crates/core/src/lib.rs`, `crates/agent/src/authority.rs`
- Test: `crates/cli/src/main.rs`
- Test: `crates/core/src/lib.rs`, `crates/agent/src/authority.rs`

**Interfaces:**
- Add `vnet expose add <network> <endpoint> --external-address <IP> --port <N> --target-port <N> --protocol tcp|udp`.
- Add `vnet expose remove <network> --external-address <IP> --port <N> --protocol tcp|udp` and `vnet expose list <network>`.
- Add an optional gateway owner identity to `GatewaySpec`; require it when ingress is configured, while allowing older egress-only configurations to omit it.
- The remote agent validates the full network config, then removes gateway settings from its local desired config when `localNode.identity` is not the gateway owner. Use this local config for reconcile, readiness, and policy health so unrelated nodes do not wait on gateway state.
- `vnet expose add` requires the named endpoint to be assigned to the configured gateway owner. Cross-node ingress targets fail with a clear error.
- Add/remove read the current `(revision, NetworkConfig)`, mutate `GatewaySpec.ingress`, and call `Store::apply_if_revision` with that revision inside the existing `AuthorityPublisher::mutate_network` and per-network writer lock. A revision conflict returns an error without overwriting concurrent edits.
- After a successful write, reconcile the network through the existing guarded path.

- [x] Test gateway-owner validation and remote authority projection for owner and non-owner nodes; verify ownerless legacy gateway behavior remains unchanged.
- [x] Test CLI TCP/UDP parsing, gateway target assignment, and revisioned exposure add/remove mutations.
- [ ] Run focused CLI tests to confirm failures before implementation.
- [x] Implement the subcommands with no additional persistence table or API route; existing revisioned network API/SDK reads and writes carry `IngressRuleSpec`.
- [x] Run focused `cargo test --locked -p vnet-cli exposure_` tests.
- [x] Test repeated removal as an error without revision change, final ingress-only gateway cleanup, gateway retention when egress remains, missing gateway owner, unavailable network, and stale revision rejection without overwriting a concurrent update.
- [ ] Commit the CLI operations.

### Task 4: Privileged end-to-end acceptance and docs

**Files:**
- Modify: `.github/workflows/ci.yml`, `README.md`, `docs/API.md`, `docs/IMPLEMENTATION_STATUS.md`, `DESIGN.md`
- Test: `crates/dataplane/src/gateway.rs` privileged integration test or `tests/integration/ingress.sh`
- Create: `examples/ingress.toml`

**Interfaces:**
- The acceptance topology uses an isolated external/provider namespace, the pre-provisioned router uplink, and one endpoint namespace.
- The test starts TCP and UDP listeners on endpoint target ports and verifies provider traffic reaches only configured translations over IPv4 and IPv6.

- [x] Add privileged tests for authorized traffic, unpublished ports, external-to-target port translation, removal, endpoint removal, drift repair, and unchanged host forwarding/firewall state.
- [x] Run the new privileged tests locally and verify their network objects are cleaned up after success; cleanup guards also run during panic.
- [x] Add the tests to the Linux CI job; document explicit bind addresses and no TLS termination in `examples/ingress.toml`, README, and API docs.
- [x] Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and the privileged ingress tests.
- [ ] Complete `cargo test --workspace --locked`; the WSL build was stopped while compiling test binaries after about 5m30.
- [ ] Commit and push the verified feature; confirm PR CI and CodeQL checks.

## Execution Notes

Tasks 1–4 are sequential because later layers consume the preceding `IngressRuleSpec` and gateway-plan behavior. Keep the work on the existing feature branch and push each reviewed, working slice so the open PR remains current.
