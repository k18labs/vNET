# Task 2 acceptance report

Base commit `8da406d958c13865c02707d52a5e21ae42d6fa52` on `feature/manual-overlay-reconcile`.

## Coverage

- Local kernel NFLOG events now carry the exact current client ID for eligible IPv4 and IPv6 subnet-only TCP allows and explicit denies. The two deny probes are identified by their opaque policy IDs. The existing one-sided selector, two-sided selector, anti-spoof, default-deny, sampled reply-deny and cleanup checks remain covered.
- A temporary unmanaged IPv4 workload has a routed source in the client subnet and no endpoint inventory entry. Its dedicated UDP policy produces a deny event with unknown attribution. Packet addresses stay out of the queried records.
- Helper-managed subnet-policy probes check the applied revision, fingerprint, forward direction, exact source endpoint ID and exclusion of both endpoint addresses.
- In same-kernel two-host emulation, node A sends an ICMP echo to node B under the subnet-only ICMP policy. Both the node B local store and controller export contain unknown attribution for this specific opaque policy. The prior HTTP policy, restart, lease and revocation checks remain covered.
- The audit design and implementation status describe exact local Namespace/Docker source eligibility, exclusions, generation fencing, the 64-endpoint expansion limit and the 4,096-observer router limit. The 4,097-observer baseline behavior is documented separately from per-policy fallback.

## Commands and outcomes

Linux runs used the existing privileged Debian container `vnet-audit-privileged-rust189-20261215` with Rust 1.89, the mounted checkout at `/work` and `CARGO_TARGET_DIR=/tmp/vnet-workspace-target`. Shell variables below denote that target directory.

- `cargo build --locked --workspace` passed.
- `cargo test --locked -p vnet-decision-audit queued_local_subnet_flows_lose_identity_after_same_address_replacement` passed its deterministic queued v2 allow/deny regression. After replacement at the same address, both old-generation decisions lose their ID, applied revision and fingerprint. Current events use the new ID.
- `cargo test --locked -p vnet-dataplane -p vnet-decision-audit` passed 66 dataplane unit tests, 3 VM TAP integration tests, 51 decision-audit unit tests and doc tests. The default invocation skipped 35 privileged dataplane cases.
- `bash tests/integration/decision_audit.sh "$CARGO_TARGET_DIR/debug/vnet" "$CARGO_TARGET_DIR/debug/vnet-agent"` passed with both families, including the specifically identified IPv6 subnet-only deny. During development an assertion initially keyed on transport protocol. Zero-snaplen capture can legitimately report Other, so the final fixture identifies the policy through its opaque ID. Concurrent namespace enumeration emitted peer-reference warnings on a passing run. An optional diagnostic variation that overmounted /run/netns with a tmpfs timed out waiting for capture setup. After remote cleanup, the standard standalone command passed again with just the success line and no warnings.
- `bash tests/integration/privileged_helper.sh "$CARGO_TARGET_DIR/debug/vnet" "$CARGO_TARGET_DIR/debug/vnet-helper"` passed all phases, including helper allow/deny attribution.
- `VNET_TARGET_DIR="$CARGO_TARGET_DIR" bash tests/integration/remote_agents.sh` exited 0. Both stores recorded unknown remote-only source attribution. Revision transitions, tunnel loss and restoration, restart with stale authority, lease expiry and credential revocation all completed.
- `cargo fmt --all --check` passed on the Windows host. The Rust 1.89 test container lacked rustfmt.
- `cargo clippy --locked --workspace --all-targets -- -D warnings` passed in the Linux container.
- `cargo test --locked --workspace` passed in the Linux container. Cargo test summaries, including nested subprocess tests, report 626 passes and 69 ignored.
- `bash -n` passed on each of the three integration scripts. `git diff --check` passed on the worktree.

## Self-review

The fixtures obtain opaque client IDs from the current endpoint inventory and identify traffic classes by opaque policy IDs. The unmatched deny and remote ICMP cases each have a distinct policy ID, so an unrelated default-deny or two-sided-selector decision cannot satisfy them. All traffic generators, sockets and namespace attachments belong to the temporary test fixtures. The acceptance change touches three integration scripts and two documentation files. The local NFLOG tests exercise Namespace endpoints. Docker and VM TAP eligibility are covered by dataplane tests. The remote acceptance uses one kernel.
