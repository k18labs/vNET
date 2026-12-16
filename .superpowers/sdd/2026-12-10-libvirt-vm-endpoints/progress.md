# SDD ledger — plan: docs/superpowers/plans/2026-12-10-libvirt-vm-endpoints.md

## Context

- User approved design and implementation plan and requested subagent use.
- Current worktree is an isolated `feature/manual-overlay-reconcile` branch.
- Plan BASE before Task 1: `d5ab1824c146415fd66bad0844d8c93efa97603b` (approved design/plan docs pushed).
- User untracked files are outside this plan; do not modify or clean them.
- A previous release-pipeline correction is committed as `5451fd7`; its Rust, package, and Linux CI completed successfully.

## Pre-flight conflict scan

| Pair / task | Shared file or interface | Producer / consumer and finding | Ruling |
|---|---|---|---|
| Task 1 / Task 2 | `EndpointAttachment::VmTap`, `Endpoint.mac`, `Endpoint.domain_uuid` | Task 1 persists the variant and metadata; Task 2 dispatches on them. Compatible. | Implement Task 1 first; Task 2 consumes the exact serialized `vm_tap` spelling and optional fields. |
| Task 1 / Task 2 | `dataplane/src/lib.rs` | Adding a public enum variant requires updating the exhaustive match before Task 2; the intermediate behavior must reject VM endpoints. | Task 1 adds only a fail-closed `VmTap` arm; Task 2 replaces it with TAP reconciliation. |
| Task 1 / Task 3 | Controller assignment and API error conversion | VM TAP endpoints must not be assignable to remote agents while the initial integration is local-only. | Controller rejects assignment and API exposes this conflict as HTTP 409. |
| Task 1 / Task 3 | `Store::create_vm_endpoint(...)` | Task 1 defines transactional persisted identity; Task 3 helper uses it for attach. | Task 3 must call the exact Task 1 method and preserve its idempotency/conflict rules. |
| Task 2 / Task 3 | `NetworkWriter::vm_tap_info(...)`, `VmTapInfo`, TAP cleanup | Task 2 owns dataplane topology and returns verified info; Task 3 uses it to produce the protocol receipt and guarded teardown. Compatible after clarifying that info is read under the writer lock. | Task 3 consumes the Task 2 method; keep network and publication locks held through the transaction and reconciliation. |
| Task 3 / Task 4 | `Operation::VmAttach/VmDetach`, `Receipt.vm_endpoint`, `HelperClient::vm_attach/vm_detach` | Task 3 defines the wire operations and typed result; Task 4 exposes those methods and CLI output. Compatible. | Task 4 must reject missing/unexpected VM receipt payloads and send no direct privileged fallback. |
| Task 1 / Task 3 | `Endpoint` schema migration and libvirt identity | Same endpoint metadata must survive controller reads and helper restart. | Migration defaults old records to namespace attachment with null MAC/domain; VM creation writes both in one transaction. |
| Task 5 / Tasks 1–4 | User-facing commands and runtime behavior | Task 5 acceptance consumes the completed CLI, helper, and dataplane implementations. | Keep Task 5 last; its QEMU/libvirt run validates the joined end-to-end path. |
| Task 1 | Own files and interfaces | Migration and constructors agree with tests; no plan-mandated duplicated test logic. | No conflict. |
| Task 2 | Own files and interfaces | Unit and privileged link tests match the TAP/bridge/veth design; no shared guest L2. | No conflict. |
| Task 3 | Own files and interfaces | Protocol, domain inspection, and helper operations match system libvirt scope; no shell invocation. | No conflict. |
| Task 4 | Own files and interfaces | CLI attach/detach flags and receipt fields are defined; XML is output, not privileged fallback. | No conflict. |
| Task 5 | Own files and interfaces | CI acceptance and docs follow only after real integration behavior exists. | No conflict. |

## Rulings

- `Ruling: Persist a guest NIC identity as (domain UUID, MAC), while separately requiring MAC uniqueness within each vNET network — one libvirt domain can have multiple interfaces — the cost if wrong is a schema migration and API adjustment.`
- `Ruling: Keep static guest IP configuration manual and only emit host-side XML — guest provisioning is explicitly a non-goal — the cost if wrong is less automation in first release.`
- `Ruling: Test QEMU in TCG mode when `/dev/kvm` is unavailable — CI/WSL environments may lack nested KVM — the cost is slower acceptance.`
- `Ruling: Task 1 updates all existing Endpoint struct literals and exhaustive matches across core/controller/dataplane/helper — the public Endpoint shape and attachment enum require workspace compile compatibility — the cost is a few mechanical changes appearing earlier than the feature behavior.`
- `Ruling: Include subnet in the VM endpoint idempotency tuple; a repeated name request for a different subnet is a conflict — subnet is part of endpoint attachment identity — the cost if wrong is that callers must detach and reattach to move a VM NIC.`
- `Ruling: Reject remote-node assignment for a VM TAP endpoint — the design limits the first version to local Linux/libvirt and requires explicit rejection until remote TAP ownership/readiness guarantees exist — the cost is that remote VM NIC assignment requires a future feature.`
- `Ruling: Map rejected remote VM assignment to HTTP 409 — endpoint attachment type conflicts with remote-agent capability — the cost if wrong is a changed API status contract.`
- `Ruling: Reconcile an already-persistent, fully ownership-verified single-queue TAP without claiming its busy guest queue; preflight and reject busy detach before changing forwarding or DNS — ordinary policy/endpoint updates must not interrupt a valid running guest path, and rejected removal must preserve other endpoints; the cost if wrong is temporary unavailability until guest shutdown, bounded by refusing any topology or ownership uncertainty.`
- `Ruling: Expose a read-only vm_tap_name derivation that does not require path readiness — detach must verify libvirt TAP references even when the dataplane is partially missing — the cost if wrong is one additional public dataplane method.`
- `Ruling: Guard generic helper tombstone/network cleanup against libvirt activity and references; fail closed when helper is unavailable in CLI direct fallback and generic local Agent — all state-removal paths must preserve VM lifecycle guarantees — the cost if wrong is requiring explicit helper-mediated detach for VM endpoint removal.`
- `Ruling: Permit cleanup when virsh definitively confirms the stored domain UUID no longer exists, while treating unavailable virsh, other command errors, and malformed output as failures — a deleted domain cannot retain an interface reference — the cost if wrong is a cleanup retry after domain recreation or virsh service recovery.`

## Task status

- [x] Task 1: Persist VM endpoint identity (commits `aaa110a`, `9028163`; task review clean after round 1)
- [x] Task 2: Create and reconcile owned per-VM TAP paths (commits `60f0e77`, `0ab60b0`, `a705b3f`, `84b34fd`, `521e928`; independent reviews clean after three fix rounds)
- Task 2: complete (commits `60f0e77`..`521e928`, review clean)
- Task 2/VM TAP CI follow-up: Clippy 1.100 found `chunks_exact_to_as_chunks` in the IPv4 test checksum; fixed by `84b34fd`. Added `vm_tap_name` for partially missing paths in `521e928`; scoped review clean. GitHub CI on `99b7c56` passed Rust, Debian package, CodeQL, and Linux networking.

## Task 1 review findings

- Important: pending endpoint and network cleanup tombstones still reserve VM `(network, MAC)` and `(domain UUID, MAC)` identities until exact cleanup acknowledgment.
- Important: Docker IPAM leases and VM endpoints share network MAC uniqueness; both allocation paths must check the other store transactionally, preserving Docker lease replay.
- Minor (deferred): reject all-zero, broadcast, and multicast VM MAC identities; carry this note into whole-branch review.

### Fix loop

- Task 1: fix round 1/5 (2 addressed, 0 open; commits `aaa110a`..`9028163`). Scoped re-review confirmed endpoint/network tombstone reservation and both VM/Docker MAC allocation orders; no new breakage.
- Task 1: CI Clippy follow-up `1f177bc` replaces three cloned test expectations with a borrowed slice. The controller all-targets Clippy check with `-D warnings` and the persistence regression passed.
- Task 1: minor (deferred): reject all-zero, broadcast, and multicast VM MAC identities; include in whole-branch review.
- Task 2 review finding: routine reconcile tried to open a busy guest TAP and failed after disabling network forwarding. Commit `0ab60b0` skips queue claim for existing ownership-verified TAPs; tests cover unrelated endpoint add/remove while busy.
- Task 2 review finding: busy detach through tombstones or whole-network teardown failed after disabling forwarding/stopping DNS. Commit `a705b3f` preflights all VM removals and holds verified queue FDs through deletion; tests cover refused detach and whole-network removal preserving the live endpoint.
- Task 2: independent reviewer `/root/review_vm_tap` approved both fixes with no Critical/Important findings. Dataplane-focused unit/privileged tests, workspace tests, Clippy, and formatting passed.
- [x] Task 3: Add helper operations and libvirt lifecycle guards (commits `a8492d2`, `e49562e`)
- Task 3: complete (commits `a8492d2`..`e49562e`, review clean)

## Task 3 review findings

- P2: virsh stderr was discarded and only stdout counted toward the 1 MiB output limit; oversized successful-command diagnostics could bypass the bound.
- P2: direct `vnet run` created a namespace endpoint before the VM-snapshot guard rejected reconciliation; rollback hit the same guard and left an endpoint-removal tombstone.
- Task 3 fix round 1/5: 2 addressed, 0 open (`e49562e`); scoped re-review found no new breakage.

- [x] Task 4: Add CLI attach/detach (commit `841599f`, independent review clean)
- Task 4: complete (commit `841599f`, review clean; one low robustness note deferred)
- Task 4: minor (deferred): reject XML 1.0 control characters in a custom helper's returned TAP name; production helper names are deterministic, but include this trust-boundary note in whole-branch review.
- [x] Task 5 implementation, independent review, local verification and hosted CI complete (commits `f259300`, `a769570`, `6003493`). Both IPv4/IPv6 guest endpoints passed on system libvirt with KVM and TCG locally; the Ubuntu 24.04 hosted `libvirt-vm`, `linux-network`, `package-deb`, `rust`, CodeQL analysis and code-scanning checks passed on `6003493`.
- Task 5 review: no blocking correctness or security findings. Minor: if network apply fails before creating state, the acceptance trap can retain its temp directory for diagnosis. This is safe and may leave test artifacts.
- Ubuntu 24.04 hosted attach follow-up (`a769570`): nftables 1.0.9 omits ingress device from JSON; verification now checks the exact kernel-reported text header and retains the policy/rule checks. Reviewed with no blocking findings.
- GitHub code scanning reported a high-severity cleartext-logging finding at the plain-text VM UUID output. `6003493` removes that unnecessary human-readable line while preserving `domain_uuid` in JSON and the API; a regression assertion passes, and the code-scanning check is green.
