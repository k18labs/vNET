# Task 1 implementation and verification

Branch `feature/manual-overlay-reconcile` advanced from `4ed6cb50b0eb80bc1c0c7d1d09ca42e18d5b202f` to `716ca90c0e57c79200a710f2598eff9e8c878cc5`.

## Implementation

- The desired route binds a prefix to an authorized peer. The inspected route records the prefix, device, table, protocol, metric, type, and scope that Linux reports. The public backend API accepts this identity for deletion. A direct route already installed for a prefix can also serve a newly authorized peer after its WireGuard configuration changes.
- Linux inspection accepts numeric and named iproute2 attributes and the compact JSON defaults for unicast, main table and boot protocol. It recognizes a direct managed route by protocol 242 and metric 4242. Legacy boot routes use the kernel default metric and require a matching inspected peer to qualify for cleanup. Extra attributes keep a route protected. A disconnected device can report the linkdown flag.
- Preflight protects each configured local tunnel IP and checks containment in either direction against protected destinations in the selected table. Ordinary unicast defaults permit more-specific destinations. The connected route exemption requires the current device, direct kernel attributes, an inspected matching interface address, and the desired connected network. Other routes on the same network remain protected. Terminal defaults protect the family.
- Cleanup passes the inspected route type, prefix, device, table, protocol, scope and available metric to `ip route del`. The initial snapshot checks every proposed IPv4 legacy metric-zero deletion for ambiguity before deleting any candidate. The backend reads fresh IPv4 state immediately before each such deletion and checks both uniqueness and identity. Both checks include competing protocol-matching rows with different metrics. There is no fallback to a broader delete.
- The regression tests cover both overlap directions, hosts on shared dual-stack subnets, table isolation, iproute2 JSON variations, terminal defaults, IPv6 orphan cleanup and the ambiguous IPv4 batch. The IPv4 integration test also passes an identity obtained before inserting a competing route directly to the Linux backend and verifies the full snapshot is preserved. The privileged overlay test now uses a shared /24 on its two WireGuard devices. The existing CLI legacy recovery fixture explicitly removes the new metric-4242 route before installing its boot-protocol predecessor.
- README and implementation status describe ownership, conflicts, and the external-writer race. Exporting the observed route from the public overlay crate required the small change in `crates/overlay/src/lib.rs`.

## Results and limitations

The test-first run produced four failing mock tests and two failing privileged CLI tests on the base implementation. The final workspace run passed 103 tests and ignored eight privileged tests by default. All eight also passed as root under Ubuntu WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`, with iproute2 6.19.0. Both additional CI integration scripts, workspace Clippy, formatting, and diff checks passed locally. Hosted CI was not run.

Linux inspection and deletion are separate operations. A concurrent route change can still occur after the final inspection. A protocol-242 route with an older default metric is preserved and can require operator attention if its prefix is desired. The workflow report lives in the repository's ignored `.superpowers/sdd` directory.

## Commands and captured output

All commands below were run from the stated Windows worktree. The Linux binaries were compiled as the WSL user, then the privileged test executables were run as root. The shell integrations consume LF-normalized copies of the checked-out scripts through process substitution.

### Initial mock regressions

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-overlay route_ownership
```

Exit code 1.

```text
   Compiling memchr v2.8.4
   Compiling serde v1.0.229
   Compiling ipnet v2.12.3
   Compiling serde_json v1.0.157
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 2.94s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b)

running 4 tests
test tests::route_ownership_protects_hosts_in_independent_tables ... FAILED
test tests::route_ownership_rejects_either_direction_of_protected_overlap ... FAILED
test tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet ... FAILED
test tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet ... FAILED

failures:

---- tests::route_ownership_protects_hosts_in_independent_tables stdout ----

thread 'tests::route_ownership_protects_hosts_in_independent_tables' (72829) panicked at crates/overlay/src/tests.rs:287:9:
10.0.0.1/24 vs 10.0.0.1/32 in 42
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- tests::route_ownership_rejects_either_direction_of_protected_overlap stdout ----

thread 'tests::route_ownership_rejects_either_direction_of_protected_overlap' (72832) panicked at crates/overlay/src/tests.rs:271:9:
10.1.0.2/32 vs 10.1.0.0/24

---- tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet stdout ----

thread 'tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet' (72830) panicked at crates/overlay/src/tests.rs:287:9:
10.0.0.1/24 vs 10.0.0.1/32 in 254

---- tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet stdout ----

thread 'tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet' (72831) panicked at crates/overlay/src/tests.rs:287:9:
fd00::1/64 vs fd00::1/128 in 254


failures:
    tests::route_ownership_protects_hosts_in_independent_tables
    tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet
    tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet
    tests::route_ownership_rejects_either_direction_of_protected_overlap

test result: FAILED. 0 passed; 4 failed; 0 ignored; 0 measured; 13 filtered out; finished in 0.00s

error: test failed, to rerun pass `-p vnet-overlay --lib`
```

### Initial CLI build

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-cli --test overlay_connectivity --no-run
```

Exit code 0.

```text
   Compiling vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.43s
  Executable tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)
```

### Initial privileged CLI regressions

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde route_ownership --ignored --test-threads=1
```

Exit code 1.

```text

running 2 tests
test route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates ... FAILED
test route_ownership_removes_only_tagged_ipv6_orphan ... FAILED

failures:

---- route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates stdout ----

thread 'route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates' (73015) panicked at crates/cli/tests/overlay_connectivity.rs:121:5:
assertion failed: !output.status.success()
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- route_ownership_removes_only_tagged_ipv6_orphan stdout ----

thread 'route_ownership_removes_only_tagged_ipv6_orphan' (73045) panicked at crates/cli/tests/overlay_connectivity.rs:705:9:
assertion failed: show("242").is_empty()


failures:
    route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates
    route_ownership_removes_only_tagged_ipv6_orphan

test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 10 filtered out; finished in 0.24s
```

### Kernel JSON samples

```powershell
wsl -d Ubuntu -u root -- unshare -n bash -c 'set -e; ip link add wg0 type wireguard; ip link set wg0 up; ip addr add 10.0.0.1/24 dev wg0; ip -6 addr add fd00::1/64 dev wg0; ip route add 10.3.0.0/16 dev wg0 proto 242 metric 4242; ip -6 route add fd42::/64 dev wg0 proto 242 metric 4242; ip -j -4 route show; ip -j -6 route show; ip -N -d -j -4 route show table all; ip -N -d -j -6 route show table all'
```

Exit code 0.

```text
[{"dst":"10.0.0.0/24","dev":"wg0","protocol":"kernel","scope":"link","prefsrc":"10.0.0.1","flags":[]},{"dst":"10.3.0.0/16","dev":"wg0","protocol":"242","scope":"link","metric":4242,"flags":[]}]
[{"dst":"fd00::/64","dev":"wg0","protocol":"kernel","metric":256,"flags":[],"pref":"medium"},{"dst":"fd42::/64","dev":"wg0","protocol":"242","metric":4242,"flags":[],"pref":"medium"}]
[{"type":"1","dst":"10.0.0.0/24","dev":"wg0","table":"254","protocol":"2","scope":"253","prefsrc":"10.0.0.1","flags":[]},{"type":"1","dst":"10.3.0.0/16","dev":"wg0","table":"254","protocol":"242","scope":"253","metric":4242,"flags":[]},{"type":"2","dst":"10.0.0.1","dev":"wg0","table":"255","protocol":"2","scope":"254","prefsrc":"10.0.0.1","flags":[]},{"type":"3","dst":"10.0.0.255","dev":"wg0","table":"255","protocol":"2","scope":"253","prefsrc":"10.0.0.1","flags":[]}]
[{"type":"1","dst":"fd00::/64","dev":"wg0","table":"254","protocol":"2","scope":"0","metric":256,"flags":[],"pref":"medium"},{"type":"1","dst":"fd42::/64","dev":"wg0","table":"254","protocol":"242","scope":"0","metric":4242,"flags":[],"pref":"medium"},{"type":"2","dst":"fd00::1","dev":"wg0","table":"255","protocol":"2","scope":"0","metric":0,"flags":[],"pref":"medium"},{"type":"5","dst":"ff00::/8","dev":"wg0","table":"255","protocol":"2","scope":"0","metric":256,"flags":[],"pref":"medium"}]
```

### Final overlay suite

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-overlay --lib
```

Exit code 0.

```text
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 2.56s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b)

running 19 tests
test tests::a_node_cannot_add_its_own_tunnel_key_as_a_remote_peer ... ok
test tests::conflicting_workload_destination_stops_before_any_backend_mutation ... ok
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test tests::interface_and_peer_inputs_are_validated ... ok
test tests::keys_require_canonical_base64_encoding_of_exactly_32_bytes ... ok
test tests::duplicate_and_overlapping_ownership_is_rejected ... ok
test tests::overlapping_prefixes_are_allowed_in_independent_contexts ... ok
test tests::reconcile_removes_stale_state_before_installing_authorized_route ... ok
test tests::reconcile_is_idempotent_after_restart_inspection ... ok
test tests::route_inspection_accepts_named_and_numeric_connected_and_managed_rows ... ok
test tests::failed_endpoint_update_retains_current_peer_and_retries_in_place ... ok
test tests::reconcile_rotates_the_local_key_even_when_the_port_is_unchanged ... ok
test tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet ... ok
test tests::reconcile_replaces_local_addresses_and_clears_a_stale_port ... ok
test tests::route_ownership_protects_hosts_in_independent_tables ... ok
test tests::route_ownership_rejects_either_direction_of_protected_overlap ... ok
test tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet ... ok
test tests::namespace_names_reject_command_argument_metacharacters ... ok
test tests::route_inspection_preserves_terminal_defaults_and_foreign_route_attributes ... ok

test result: ok. 18 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s
```

### Final privileged overlay test

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b --ignored --test-threads=1
```

Exit code 0.

```text

running 1 test
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 18 filtered out; finished in 0.40s
```

### Final CLI test build

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-cli --test overlay_connectivity --no-run
```

Exit code 0.

```text
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
   Compiling vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
   Compiling vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
   Compiling vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 6.16s
  Executable tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)
```

### Final privileged CLI suite

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde --ignored --test-threads=1
```

Exit code 0.

```text

running 6 tests
test cli_preserves_an_existing_root_interface_with_the_requested_name ... ok
test cli_preserves_workload_route_when_remote_authorization_conflicts ... ok
test cli_reconciles_encrypted_connectivity_between_router_namespaces ... ok
test cli_rolls_back_new_interface_when_wireguard_setup_cannot_start ... ok
test route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates ... ok
test route_ownership_removes_only_tagged_ipv6_orphan ... ok

test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 6.71s
```

### Formatting

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo fmt --all -- --check
```

Exit code 0. The command produced no output.

### Workspace Clippy

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo clippy --locked --workspace --all-targets -- -D warnings
```

Exit code 0.

```text
    Checking vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Checking vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
    Checking vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
    Checking vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2.57s
```

### Workspace tests

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked --workspace
```

Exit code 0.

```text
   Compiling vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
   Compiling vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
   Compiling vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 8.00s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_agent-8f8982d48c31f776)

running 6 tests
test tests::zero_reconciliation_interval_is_rejected ... ok
test tests::failed_revision_records_error_and_is_retried ... ok
test tests::shutdown_before_start_is_idempotent ... ok
test tests::a_new_agent_reapplies_persisted_state_after_restart ... ok
test tests::successful_revision_is_recorded_and_not_reapplied ... ok
test tests::endpoint_and_network_tombstones_are_applied_once ... ok

test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/main.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_agent-16a746c3a89a63bd)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_api-397e612f40670e2c)

running 14 tests
test tests::api_tokens_must_be_long_and_single_line ... ok
test tests::health_check_remains_available_without_credentials ... ok
test tests::network_update_requires_if_match_and_accepts_quoted_revision ... ok
test tests::identity_routes_require_admin_auth_and_reject_reused_tokens ... ok
test tests::authenticated_requests_larger_than_the_limit_are_rejected ... ok
test tests::v1_routes_reject_an_incorrect_bearer_token ... ok
test tests::stale_if_match_returns_stable_error_and_current_etag ... ok
test tests::request_id_is_echoed_or_rejected_when_unsafe ... ok
test tests::endpoint_mutations_advance_the_network_etag ... ok
test tests::v1_routes_reject_requests_without_a_bearer_token ... ok
test tests::ordinary_mutations_are_limited_but_reads_remain_available ... ok
test tests::v1_routes_accept_the_configured_bearer_token ... ok
test tests::identity_enrollment_lifecycle_is_exposed_to_authenticated_admins ... ok
test tests::enrollment_issuance_and_consumption_share_the_stricter_bucket ... ok

test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/main.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet-11f2340eed34687b)

running 3 tests
test tests::stats_refuses_to_create_or_report_an_unavailable_database_as_empty ... ok
test tests::failed_present_reconciliation_is_counted_as_failed ... ok
test tests::stats_count_present_networks_endpoints_and_reconciliation_state ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/daemon.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnetd-23920e74fc22ea5c)

running 9 tests
test tests::complete_tls_configuration_is_accepted_for_remote_bind ... ok
test tests::token_file_rejects_oversized_input ... ok
test tests::token_file_rejects_short_tokens ... ok
test tests::partial_tls_configuration_is_rejected_even_on_loopback ... ok
test tests::remote_bind_requires_mutual_tls_configuration ... ok
test tests::loopback_keeps_http_as_the_default ... ok
test tests::token_file_accepts_one_trailing_line_ending ... ok
test tests::token_file_rejects_group_or_world_permissions ... ok
test tests::mutual_tls_rejects_clients_without_or_outside_the_configured_trust_chain ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)

running 12 tests
test cli_preserves_an_existing_root_interface_with_the_requested_name ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test cli_preserves_workload_route_when_remote_authorization_conflicts ... ignored, requires root, nftables, iproute2, wireguard-tools, and kernel WireGuard support
test cli_reconciles_encrypted_connectivity_between_router_namespaces ... ignored, requires root, nftables, iproute2, ping, wireguard-tools, and kernel WireGuard support
test cli_rolls_back_new_interface_when_wireguard_setup_cannot_start ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_removes_only_tagged_ipv6_orphan ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test rejects_symlink_to_protected_private_key ... ok
test accepts_owner_only_canonical_private_key ... ok
test rejects_private_key_files_with_permissions_outside_mode_0600 ... ok
test rejects_missing_and_non_regular_private_key_files ... ok
test rejects_invalid_private_key_contents ... ok
test rejects_invalid_network_membership_key_port_and_addresses ... ok

test result: ok. 6 passed; 0 failed; 6 ignored; 0 measured; 0 filtered out; finished in 0.06s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_controller-f1a90020d0b18cd5)

running 10 tests
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_core-9e241c4eb37ca277)
test tests::database_and_sidecar_files_are_owner_only ... ok
test tests::network_deletion_preserves_a_revisioned_tombstone ... ok
test tests::duplicate_endpoint_names_are_rejected ... ok
test tests::checked_apply_rejects_missing_and_stale_revisions_without_mutating ... ok
test tests::endpoint_changes_advance_revision_and_leave_removal_tombstones ... ok
test tests::network_cannot_be_recreated_until_deletion_is_acknowledged ... ok
test tests::endpoint_allocations_are_unique_and_reserve_gateway_address ... ok
test tests::reconciliation_status_preserves_last_success_and_clears_old_error ... ok
test tests::revisions_increase_when_configuration_is_applied ... ok
test tests::endpoint_revision_check_and_write_are_one_atomic_operation ... ok

test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s


running 7 tests
test tests::rejects_duplicate_policy_names ... ok
test tests::accepts_nested_non_overlapping_subnets ... ok
test tests::rejects_reserved_local_link_ranges ... ok
test tests::rejects_overlapping_subnets ... ok
test tests::rejects_subnet_outside_network ... ok
test tests::rejects_uppercase_or_unsafe_names ... ok
test tests::validates_dns_domain_labels ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dataplane-f4fcd5d7a2a089b2)

running 2 tests
test linux::tests::linux_backend_repairs_a_partial_endpoint_link_after_restart ... ignored, requires root, iproute2, and nftables
test tests::router_namespace_name_preserves_existing_names ... ok

test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dns-c2ea98f9b78e06ec)

running 11 tests
test tests::identical_names_and_overlapping_ips_are_isolated ... ok
test server::tests::malformed_datagrams_do_not_stop_the_server ... ok
test tests::lifecycle_has_no_stale_answers_and_failed_update_is_atomic ... ok
test server::tests::oversized_answer_is_truncated_and_keeps_the_original_question ... ok
test tests::teardown_and_forwarding_are_explicit ... ok
test tests::validates_names_and_zones ... ok
test server::tests::tcp_rejects_frames_above_the_message_limit ... ok
test server::tests::tcp_rejects_incomplete_and_invalid_frames_without_stopping_udp ... ok
test server::tests::startup_query_scope_nxdomain_nodata_and_shutdown ... ok
test server::tests::tcp_queries_are_network_scoped_and_match_udp_answers ... ok
test server::tests::tcp_closes_connections_after_the_query_limit ... ok

test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.46s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_identity-224b0ab6ee12df04)

running 18 tests
test tests::enrollment_secret_is_not_stored ... ok
test tests::duplicate_keys_and_overlapping_prefix_ownership_are_rejected ... ok
test tests::database_and_sidecars_are_owner_only ... ok
test tests::local_private_key_must_match_enrolled_public_key ... ok
test tests::active_authorization_builds_dynamic_remote_peers ... ok
test tests::enrollment_token_is_one_use_and_expired_tokens_stay_invalid ... ok
test tests::identity_can_join_multiple_networks_only_with_its_existing_key ... ok
test tests::missing_or_revoked_local_membership_is_rejected ... ok
test tests::overlapping_prefixes_are_rejected_within_one_network ... ok
test tests::revoked_nodes_are_absent_from_overlay_authorization ... ok
test tests::membership_persists_when_database_is_reopened ... ok
test tests::same_prefix_is_allowed_in_different_networks_with_isolated_peer_views ... ok
test tests::legacy_schema_migration_preserves_memberships_in_explicit_scope ... ok
test tests::malformed_stored_peer_prefix_conflicts_are_rejected_by_overlay_validation ... ok
test tests::rotation_requires_the_expected_current_key ... ok
test tests::stored_authorizations_are_normalized_and_explicit_addresses_retain_host_bits ... ok
test tests::underlay_endpoint_rejects_unusable_addresses_and_unknown_nodes ... ok
test tests::wrong_token_does_not_enroll_a_node ... ok

test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-2f2e188bdbaa6528)

running 19 tests
test tests::a_node_cannot_add_its_own_tunnel_key_as_a_remote_peer ... ok
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test tests::duplicate_and_overlapping_ownership_is_rejected ... ok
test tests::interface_and_peer_inputs_are_validated ... ok
test tests::keys_require_canonical_base64_encoding_of_exactly_32_bytes ... ok
test tests::conflicting_workload_destination_stops_before_any_backend_mutation ... ok
test tests::namespace_names_reject_command_argument_metacharacters ... ok
test tests::reconcile_is_idempotent_after_restart_inspection ... ok
test tests::route_inspection_preserves_terminal_defaults_and_foreign_route_attributes ... ok
test tests::route_ownership_protects_hosts_in_independent_tables ... ok
test tests::reconcile_replaces_local_addresses_and_clears_a_stale_port ... ok
test tests::overlapping_prefixes_are_allowed_in_independent_contexts ... ok
test tests::reconcile_removes_stale_state_before_installing_authorized_route ... ok
test tests::failed_endpoint_update_retains_current_peer_and_retries_in_place ... ok
test tests::reconcile_rotates_the_local_key_even_when_the_port_is_unchanged ... ok
test tests::route_inspection_accepts_named_and_numeric_connected_and_managed_rows ... ok
test tests::route_ownership_rejects_either_direction_of_protected_overlap ... ok
test tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet ... ok
test tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet ... ok

test result: ok. 18 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s

   Doc-tests vnet_agent

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_api

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_controller

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_core

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_dataplane

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_dns

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_identity

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_overlay

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### Diff whitespace check

```powershell
git diff --check
```

Exit code 0.

```text
warning: in the working copy of 'README.md', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/cli/tests/overlay_connectivity.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/backend.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/reconcile.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/tests.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'docs/IMPLEMENTATION_STATUS.md', LF will be replaced by CRLF the next time Git touches it
```

### Privileged dataplane test

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dataplane-f4fcd5d7a2a089b2 --ignored --test-threads=1
```

Exit code 0.

```text

running 1 test
test linux::tests::linux_backend_repairs_a_partial_endpoint_link_after_restart ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.61s
```

### Local namespace integration

```powershell
wsl -d Ubuntu -u root -- bash -c 'bash <(sed "s/\r$//" tests/integration/local_network.sh) /home/imattas/.cache/vnet-overlay-reconcile-target/debug/vnet'
```

Exit code 0.

```text
local namespace integration passed (IPv4/IPv6 TCP and ICMP allow, overlapping-network isolation, IPv4/IPv6 anti-spoofing, deny precedence, no default egress, process and signal cleanup)
```

### Private DNS integration

```powershell
wsl -d Ubuntu -u root -- bash -c 'bash <(sed "s/\r$//" tests/integration/private_dns.sh) /home/imattas/.cache/vnet-overlay-reconcile-target/debug/vnet'
```

Exit code 0.

```text
private DNS integration passed (UDP/TCP, IPv4/IPv6 namespace resolvers, lifecycle, overlapping-network scope)
```

### Commit

```powershell
git diff --cached --check
git commit -m "Protect tenant routes and delete only inspected overlay routes"
git rev-parse HEAD
git status --short --branch
```

```text
[feature/manual-overlay-reconcile 716ca90] Protect tenant routes and delete only inspected overlay routes
 7 files changed, 602 insertions(+), 85 deletions(-)
716ca90c0e57c79200a710f2598eff9e8c878cc5
## feature/manual-overlay-reconcile...origin/feature/manual-overlay-reconcile [ahead 2]
```

## Fix round 1

The fix advances `716ca90c0e57c79200a710f2598eff9e8c878cc5` to `46ce7866d6b9c022383ee706c0df7fe57564e105`.

An inspected direct route can share its deletion selectors with another row that carries a gateway or other forwarding attributes. Inspection now counts rows before classifying ownership, scoped by namespace, routing table, destination, device and protocol. A nonzero candidate metric must match. A legacy IPv4 boot route with a wildcard metric counts every competing metric. The ambiguity check conservatively includes rows with additional attributes, including device references in multipath entries and unresolved nexthop IDs.

The reconciliation preflight rejects the entire stale-route batch if any candidate is ambiguous. Immediately before issuing a deletion, the backend rereads the exact destination and checks the observed candidate still exists and has unique deletion selectors. The deletion command still supplies its original observed type, prefix, table, device, protocol, metric when present, and scope. External route changes remain possible between the last inspection and deletion.

The test-first mock regression failed on the fix base because reconciliation accepted the ambiguous batch. The privileged CLI regression checks two direct routes and one competing IPv6 gateway route. It verifies ambiguity during inspection, rejection by the backend and CLI, and preservation of all three rows. The other privileged CLI tests cover a successfully removed IPv6 orphan with a distinct metric and protection of ambiguous IPv4 legacy routes.

The workspace passed 104 tests with nine privileged tests ignored by default. The seven privileged CLI tests and the privileged overlay connectivity test passed separately. The earlier dataplane privileged result belongs to the initial implementation round. This round also passed workspace Clippy, formatting and diff checks under Ubuntu WSL2. The commit has no pending tracked changes.

### Initial mock regression

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-overlay ambiguous_deletion_selectors
```

Exit code 1.

```text
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.07s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b)

running 1 test
test tests::ambiguous_deletion_selectors_stop_the_entire_batch ... FAILED

failures:

---- tests::ambiguous_deletion_selectors_stop_the_entire_batch stdout ----

thread 'tests::ambiguous_deletion_selectors_stop_the_entire_batch' (88850) panicked at crates/overlay/src/tests.rs:450:5:
ambiguous route deletion was accepted
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    tests::ambiguous_deletion_selectors_stop_the_entire_batch

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 19 filtered out; finished in 0.00s

error: test failed, to rerun pass `-p vnet-overlay --lib`
```

### Build privileged CLI tests

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-cli --test overlay_connectivity --no-run
```

Exit code 0.

```text
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
   Compiling vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
   Compiling vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
   Compiling vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 7.39s
  Executable tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)
```

### Overlay suite

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-overlay --lib
```

Exit code 0.

```text
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 3.45s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b)

running 20 tests
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test tests::interface_and_peer_inputs_are_validated ... ok
test tests::ambiguous_deletion_selectors_stop_the_entire_batch ... ok
test tests::conflicting_workload_destination_stops_before_any_backend_mutation ... ok
test tests::a_node_cannot_add_its_own_tunnel_key_as_a_remote_peer ... ok
test tests::keys_require_canonical_base64_encoding_of_exactly_32_bytes ... ok
test tests::namespace_names_reject_command_argument_metacharacters ... ok
test tests::duplicate_and_overlapping_ownership_is_rejected ... ok
test tests::overlapping_prefixes_are_allowed_in_independent_contexts ... ok
test tests::reconcile_removes_stale_state_before_installing_authorized_route ... ok
test tests::reconcile_is_idempotent_after_restart_inspection ... ok
test tests::failed_endpoint_update_retains_current_peer_and_retries_in_place ... ok
test tests::reconcile_replaces_local_addresses_and_clears_a_stale_port ... ok
test tests::route_inspection_accepts_named_and_numeric_connected_and_managed_rows ... ok
test tests::route_inspection_preserves_terminal_defaults_and_foreign_route_attributes ... ok
test tests::reconcile_rotates_the_local_key_even_when_the_port_is_unchanged ... ok
test tests::route_ownership_rejects_either_direction_of_protected_overlap ... ok
test tests::route_ownership_protects_hosts_in_independent_tables ... ok
test tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet ... ok
test tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet ... ok

test result: ok. 19 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### Privileged overlay test

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b --ignored --test-threads=1
```

Exit code 0.

```text

running 1 test
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 19 filtered out; finished in 0.33s
```

### Privileged CLI suite

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde --ignored --test-threads=1
```

Exit code 0.

```text

running 7 tests
test cli_preserves_an_existing_root_interface_with_the_requested_name ... ok
test cli_preserves_workload_route_when_remote_authorization_conflicts ... ok
test cli_reconciles_encrypted_connectivity_between_router_namespaces ... ok
test cli_rolls_back_new_interface_when_wireguard_setup_cannot_start ... ok
test route_ownership_ambiguous_ipv6_gateway_preserves_all_candidates ... ok
test route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates ... ok
test route_ownership_removes_only_tagged_ipv6_orphan ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 7.59s
```

### Formatting

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo fmt --all -- --check
```

Exit code 0. The command produced no output.

### Clippy

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo clippy --locked --workspace --all-targets -- -D warnings
```

Exit code 0.

```text
    Checking vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Checking vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
    Checking vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
    Checking vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2.52s
```

### Workspace suite

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked --workspace
```

Exit code 0.

```text
   Compiling vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
   Compiling vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
   Compiling vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 4.75s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_agent-8f8982d48c31f776)

running 6 tests
test tests::failed_revision_records_error_and_is_retried ... ok
test tests::shutdown_before_start_is_idempotent ... ok
test tests::zero_reconciliation_interval_is_rejected ... ok
test tests::a_new_agent_reapplies_persisted_state_after_restart ... ok
test tests::endpoint_and_network_tombstones_are_applied_once ... ok
test tests::successful_revision_is_recorded_and_not_reapplied ... ok

test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/main.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_agent-16a746c3a89a63bd)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_api-397e612f40670e2c)

running 14 tests
test tests::api_tokens_must_be_long_and_single_line ... ok
test tests::identity_routes_require_admin_auth_and_reject_reused_tokens ... ok
test tests::ordinary_mutations_are_limited_but_reads_remain_available ... ok
test tests::endpoint_mutations_advance_the_network_etag ... ok
test tests::request_id_is_echoed_or_rejected_when_unsafe ... ok
test tests::health_check_remains_available_without_credentials ... ok
test tests::stale_if_match_returns_stable_error_and_current_etag ... ok
test tests::identity_enrollment_lifecycle_is_exposed_to_authenticated_admins ... ok
test tests::v1_routes_accept_the_configured_bearer_token ... ok
test tests::v1_routes_reject_an_incorrect_bearer_token ... ok
test tests::enrollment_issuance_and_consumption_share_the_stricter_bucket ... ok
test tests::authenticated_requests_larger_than_the_limit_are_rejected ... ok
test tests::v1_routes_reject_requests_without_a_bearer_token ... ok
test tests::network_update_requires_if_match_and_accepts_quoted_revision ... ok

test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/main.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet-11f2340eed34687b)

running 3 tests
test tests::failed_present_reconciliation_is_counted_as_failed ... ok
test tests::stats_refuses_to_create_or_report_an_unavailable_database_as_empty ... ok
test tests::stats_count_present_networks_endpoints_and_reconciliation_state ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/daemon.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnetd-23920e74fc22ea5c)

running 9 tests
test tests::loopback_keeps_http_as_the_default ... ok
test tests::partial_tls_configuration_is_rejected_even_on_loopback ... ok
test tests::remote_bind_requires_mutual_tls_configuration ... ok
test tests::token_file_rejects_short_tokens ... ok
test tests::token_file_accepts_one_trailing_line_ending ... ok
test tests::token_file_rejects_oversized_input ... ok
test tests::complete_tls_configuration_is_accepted_for_remote_bind ... ok
test tests::token_file_rejects_group_or_world_permissions ... ok
test tests::mutual_tls_rejects_clients_without_or_outside_the_configured_trust_chain ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)

running 13 tests
test cli_preserves_an_existing_root_interface_with_the_requested_name ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test cli_preserves_workload_route_when_remote_authorization_conflicts ... ignored, requires root, nftables, iproute2, wireguard-tools, and kernel WireGuard support
test cli_reconciles_encrypted_connectivity_between_router_namespaces ... ignored, requires root, nftables, iproute2, ping, wireguard-tools, and kernel WireGuard support
test cli_rolls_back_new_interface_when_wireguard_setup_cannot_start ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_ambiguous_ipv6_gateway_preserves_all_candidates ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_removes_only_tagged_ipv6_orphan ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test rejects_symlink_to_protected_private_key ... ok
test accepts_owner_only_canonical_private_key ... ok
test rejects_missing_and_non_regular_private_key_files ... ok
test rejects_invalid_private_key_contents ... ok
test rejects_private_key_files_with_permissions_outside_mode_0600 ... ok
test rejects_invalid_network_membership_key_port_and_addresses ... ok

test result: ok. 6 passed; 0 failed; 7 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_controller-f1a90020d0b18cd5)

running 10 tests
test tests::database_and_sidecar_files_are_owner_only ... ok
test tests::checked_apply_rejects_missing_and_stale_revisions_without_mutating ... ok
test tests::reconciliation_status_preserves_last_success_and_clears_old_error ... ok
test tests::revisions_increase_when_configuration_is_applied ... ok
test tests::endpoint_allocations_are_unique_and_reserve_gateway_address ... ok
test tests::endpoint_revision_check_and_write_are_one_atomic_operation ... ok
test tests::network_cannot_be_recreated_until_deletion_is_acknowledged ... ok
test tests::duplicate_endpoint_names_are_rejected ... ok
test tests::endpoint_changes_advance_revision_and_leave_removal_tombstones ... ok
test tests::network_deletion_preserves_a_revisioned_tombstone ... ok

test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_core-9e241c4eb37ca277)

running 7 tests
test tests::accepts_nested_non_overlapping_subnets ... ok
test tests::rejects_duplicate_policy_names ... ok
test tests::rejects_overlapping_subnets ... ok
test tests::rejects_subnet_outside_network ... ok
test tests::rejects_uppercase_or_unsafe_names ... ok
test tests::rejects_reserved_local_link_ranges ... ok
test tests::validates_dns_domain_labels ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dataplane-f4fcd5d7a2a089b2)

running 2 tests
test linux::tests::linux_backend_repairs_a_partial_endpoint_link_after_restart ... ignored, requires root, iproute2, and nftables
test tests::router_namespace_name_preserves_existing_names ... ok

test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dns-c2ea98f9b78e06ec)

running 11 tests
test server::tests::malformed_datagrams_do_not_stop_the_server ... ok
test server::tests::oversized_answer_is_truncated_and_keeps_the_original_question ... ok
test server::tests::startup_query_scope_nxdomain_nodata_and_shutdown ... ok
test server::tests::tcp_queries_are_network_scoped_and_match_udp_answers ... ok
test tests::identical_names_and_overlapping_ips_are_isolated ... ok
test tests::lifecycle_has_no_stale_answers_and_failed_update_is_atomic ... ok
test tests::teardown_and_forwarding_are_explicit ... ok
test tests::validates_names_and_zones ... ok
test server::tests::tcp_rejects_frames_above_the_message_limit ... ok
test server::tests::tcp_rejects_incomplete_and_invalid_frames_without_stopping_udp ... ok
test server::tests::tcp_closes_connections_after_the_query_limit ... ok

test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.36s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_identity-224b0ab6ee12df04)

running 18 tests
test tests::database_and_sidecars_are_owner_only ... ok
test tests::active_authorization_builds_dynamic_remote_peers ... ok
test tests::enrollment_secret_is_not_stored ... ok
test tests::enrollment_token_is_one_use_and_expired_tokens_stay_invalid ... ok
test tests::duplicate_keys_and_overlapping_prefix_ownership_are_rejected ... ok
test tests::identity_can_join_multiple_networks_only_with_its_existing_key ... ok
test tests::local_private_key_must_match_enrolled_public_key ... ok
test tests::missing_or_revoked_local_membership_is_rejected ... ok
test tests::legacy_schema_migration_preserves_memberships_in_explicit_scope ... ok
test tests::overlapping_prefixes_are_rejected_within_one_network ... ok
test tests::revoked_nodes_are_absent_from_overlay_authorization ... ok
test tests::membership_persists_when_database_is_reopened ... ok
test tests::same_prefix_is_allowed_in_different_networks_with_isolated_peer_views ... ok
test tests::wrong_token_does_not_enroll_a_node ... ok
test tests::rotation_requires_the_expected_current_key ... ok
test tests::stored_authorizations_are_normalized_and_explicit_addresses_retain_host_bits ... ok
test tests::underlay_endpoint_rejects_unusable_addresses_and_unknown_nodes ... ok
test tests::malformed_stored_peer_prefix_conflicts_are_rejected_by_overlay_validation ... ok

test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-2f2e188bdbaa6528)

running 20 tests
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test tests::interface_and_peer_inputs_are_validated ... ok
test tests::conflicting_workload_destination_stops_before_any_backend_mutation ... ok
test tests::ambiguous_deletion_selectors_stop_the_entire_batch ... ok
test tests::a_node_cannot_add_its_own_tunnel_key_as_a_remote_peer ... ok
test tests::duplicate_and_overlapping_ownership_is_rejected ... ok
test tests::namespace_names_reject_command_argument_metacharacters ... ok
test tests::overlapping_prefixes_are_allowed_in_independent_contexts ... ok
test tests::reconcile_is_idempotent_after_restart_inspection ... ok
test tests::reconcile_replaces_local_addresses_and_clears_a_stale_port ... ok
test tests::route_inspection_accepts_named_and_numeric_connected_and_managed_rows ... ok
test tests::route_inspection_preserves_terminal_defaults_and_foreign_route_attributes ... ok
test tests::failed_endpoint_update_retains_current_peer_and_retries_in_place ... ok
test tests::reconcile_removes_stale_state_before_installing_authorized_route ... ok
test tests::reconcile_rotates_the_local_key_even_when_the_port_is_unchanged ... ok
test tests::keys_require_canonical_base64_encoding_of_exactly_32_bytes ... ok
test tests::route_ownership_protects_hosts_in_independent_tables ... ok
test tests::route_ownership_rejects_either_direction_of_protected_overlap ... ok
test tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet ... ok
test tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet ... ok

test result: ok. 19 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_agent

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_api

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_controller

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_core

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_dataplane

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_dns

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_identity

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_overlay

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### Diff whitespace check

```powershell
git diff --check
```

Exit code 0.

```text
warning: in the working copy of 'README.md', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/cli/tests/overlay_connectivity.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/backend.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/reconcile.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/tests.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'docs/IMPLEMENTATION_STATUS.md', LF will be replaced by CRLF the next time Git touches it
```

### Commit

```powershell
git diff --cached --check; if ($LASTEXITCODE -eq 0) { git commit -m "Reject ambiguous route deletions across the cleanup batch" }
```

Exit code 0.

```text
[feature/manual-overlay-reconcile 46ce786] Reject ambiguous route deletions across the cleanup batch
 6 files changed, 142 insertions(+), 37 deletions(-)
```

## Fix round 2

This fix advances `46ce7866d6b9c022383ee706c0df7fe57564e105` to `4b4606ab0cb9b7b30077ec33de8f658c88b21e3b`.

- IPv6 inspection includes competing nexthop-object entries in the selected table even when their expanded top-level device differs from the managed device. The stale-batch preflight and the immediate per-route recheck use the same inspection logic.
- Tagged IPv4 candidates now count only unicast, link-scope competitors matching their other deletion selectors. The direct route can therefore be deleted while a distinct global-scope gateway route survives. Legacy IPv4 boot routes retain the broader comparison required for wildcard metric zero.
- Two mock regressions and two root CLI regressions failed on the fix base. The IPv6 root test confirmed that the Linux kernel and iproute2 exposed a nexthop object with its expanded device in a disposable network namespace. It then verified preservation of the object route, the competing direct route, and a separate earlier candidate. The IPv4 root test checked that the global gateway survived and the tagged direct route was removed. Unit tests also distinguish route type and cover the broader legacy safeguard.
- Reconciliation's existing batch preflight already checks the backend's ambiguity set before any mutation. Its behavior is covered through the mock backend and production CLI entry point.
- Local verification passed 107 workspace tests. All 11 tests ignored by that run also passed separately as root, including nine privileged CLI tests. Formatting, workspace Clippy and diff checks passed. Hosted CI was not run. The documented external-writer race between inspection and deletion remains.

### Initial mock regressions

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-overlay deletion_selectors
```

Exit code 1.

```text
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.05s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b)

running 3 tests
test tests::ambiguous_deletion_selectors_stop_the_entire_batch ... ok
test tests::deletion_selectors_distinguish_ipv4_scope_and_type ... FAILED
test tests::deletion_selectors_include_expanded_ipv6_nexthop_objects ... FAILED

failures:

---- tests::deletion_selectors_distinguish_ipv4_scope_and_type stdout ----

thread 'tests::deletion_selectors_distinguish_ipv4_scope_and_type' (95904) panicked at crates/overlay/src/tests.rs:486:39:
called `Result::unwrap()` on an `Err` value: AmbiguousRoute(10.2.0.0/16)
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- tests::deletion_selectors_include_expanded_ipv6_nexthop_objects stdout ----

thread 'tests::deletion_selectors_include_expanded_ipv6_nexthop_objects' (95905) panicked at crates/overlay/src/tests.rs:472:5:
assertion failed: matches!(reconcile(&mut backend, &desired),
    Err(ReconcileError::AmbiguousRoute(_)))


failures:
    tests::deletion_selectors_distinguish_ipv4_scope_and_type
    tests::deletion_selectors_include_expanded_ipv6_nexthop_objects

test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 19 filtered out; finished in 0.00s

error: test failed, to rerun pass `-p vnet-overlay --lib`
```

### Initial CLI build

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-cli --test overlay_connectivity --no-run
```

Exit code 0.

```text
   Compiling vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.49s
  Executable tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)
```

### Initial privileged CLI regressions

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde route_ownership_selector --ignored --test-threads=1
```

Exit code 1.

```text

running 2 tests
test route_ownership_selector_ipv4_scope_preserves_gateway_and_removes_direct_route ... FAILED
test route_ownership_selector_ipv6_object_on_another_device_stops_cleanup ... FAILED

failures:

---- route_ownership_selector_ipv4_scope_preserves_gateway_and_removes_direct_route stdout ----

thread 'route_ownership_selector_ipv4_scope_preserves_gateway_and_removes_direct_route' (96667) panicked at crates/cli/tests/overlay_connectivity.rs:853:9:
"/home/imattas/.cache/vnet-overlay-reconcile-target/debug/vnet" "--db" "/tmp/vnet-overlay-test-96666-0/orphan.db" "overlay" "reconcile" "--network" "overlay-scope4-96666" "--identity" "local" "--private-key-file" "/tmp/vnet-overlay-test-96666-0/local.key" "--address" "10.254.9.1/32" "--listen-port" "51820" failed:
Error: ambiguous route deletion for 10.254.2.0/24

note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- route_ownership_selector_ipv6_object_on_another_device_stops_cleanup stdout ----

thread 'route_ownership_selector_ipv6_object_on_another_device_stops_cleanup' (96691) panicked at crates/cli/tests/overlay_connectivity.rs:834:9:
assertion failed: state.ambiguous_routes.contains(route)


failures:
    route_ownership_selector_ipv4_scope_preserves_gateway_and_removes_direct_route
    route_ownership_selector_ipv6_object_on_another_device_stops_cleanup

test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 13 filtered out; finished in 0.14s
```

### Final CLI build

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-cli --test overlay_connectivity --no-run
```

Exit code 0.

```text
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
   Compiling vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
   Compiling vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
   Compiling vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 3.01s
  Executable tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)
```

### Overlay unit tests

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-overlay --lib
```

Exit code 0.

```text
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.08s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b)

running 23 tests
test tests::a_node_cannot_add_its_own_tunnel_key_as_a_remote_peer ... ok
test tests::conflicting_workload_destination_stops_before_any_backend_mutation ... ok
test tests::ambiguous_deletion_selectors_stop_the_entire_batch ... ok
test tests::interface_and_peer_inputs_are_validated ... ok
test tests::deletion_selectors_include_expanded_ipv6_nexthop_objects ... ok
test tests::keys_require_canonical_base64_encoding_of_exactly_32_bytes ... ok
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test tests::deletion_selectors_distinguish_ipv4_scope_and_type ... ok
test tests::duplicate_and_overlapping_ownership_is_rejected ... ok
test tests::namespace_names_reject_command_argument_metacharacters ... ok
test tests::legacy_ipv4_wildcard_metric_keeps_the_broader_ambiguity_check ... ok
test tests::overlapping_prefixes_are_allowed_in_independent_contexts ... ok
test tests::reconcile_removes_stale_state_before_installing_authorized_route ... ok
test tests::failed_endpoint_update_retains_current_peer_and_retries_in_place ... ok
test tests::reconcile_is_idempotent_after_restart_inspection ... ok
test tests::reconcile_replaces_local_addresses_and_clears_a_stale_port ... ok
test tests::route_inspection_preserves_terminal_defaults_and_foreign_route_attributes ... ok
test tests::route_inspection_accepts_named_and_numeric_connected_and_managed_rows ... ok
test tests::route_ownership_protects_hosts_in_independent_tables ... ok
test tests::reconcile_rotates_the_local_key_even_when_the_port_is_unchanged ... ok
test tests::route_ownership_rejects_either_direction_of_protected_overlap ... ok
test tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet ... ok
test tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet ... ok

test result: ok. 22 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### Privileged CLI tests

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde --ignored --test-threads=1
```

Exit code 0.

```text

running 9 tests
test cli_preserves_an_existing_root_interface_with_the_requested_name ... ok
test cli_preserves_workload_route_when_remote_authorization_conflicts ... ok
test cli_reconciles_encrypted_connectivity_between_router_namespaces ... ok
test cli_rolls_back_new_interface_when_wireguard_setup_cannot_start ... ok
test route_ownership_ambiguous_ipv6_gateway_preserves_all_candidates ... ok
test route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates ... ok
test route_ownership_removes_only_tagged_ipv6_orphan ... ok
test route_ownership_selector_ipv4_scope_preserves_gateway_and_removes_direct_route ... ok
test route_ownership_selector_ipv6_object_on_another_device_stops_cleanup ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 6.27s
```

### Privileged overlay test

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b --ignored --test-threads=1
```

Exit code 0.

```text

running 1 test
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 22 filtered out; finished in 0.45s
```

### Privileged dataplane test

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dataplane-f4fcd5d7a2a089b2 --ignored --test-threads=1
```

Exit code 0.

```text

running 1 test
test linux::tests::linux_backend_repairs_a_partial_endpoint_link_after_restart ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.59s
```

### Workspace tests

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked --workspace
```

Exit code 0.

```text
   Compiling vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
   Compiling vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
   Compiling vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
   Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 2.00s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_agent-8f8982d48c31f776)

running 6 tests
test tests::shutdown_before_start_is_idempotent ... ok
test tests::a_new_agent_reapplies_persisted_state_after_restart ... ok
test tests::failed_revision_records_error_and_is_retried ... ok
test tests::successful_revision_is_recorded_and_not_reapplied ... ok
test tests::endpoint_and_network_tombstones_are_applied_once ... ok
test tests::zero_reconciliation_interval_is_rejected ... ok

test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/main.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_agent-16a746c3a89a63bd)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_api-397e612f40670e2c)

running 14 tests
test tests::api_tokens_must_be_long_and_single_line ... ok
test tests::health_check_remains_available_without_credentials ... ok
test tests::authenticated_requests_larger_than_the_limit_are_rejected ... ok
test tests::ordinary_mutations_are_limited_but_reads_remain_available ... ok
test tests::network_update_requires_if_match_and_accepts_quoted_revision ... ok
test tests::endpoint_mutations_advance_the_network_etag ... ok
test tests::v1_routes_reject_an_incorrect_bearer_token ... ok
test tests::enrollment_issuance_and_consumption_share_the_stricter_bucket ... ok
test tests::identity_routes_require_admin_auth_and_reject_reused_tokens ... ok
test tests::v1_routes_accept_the_configured_bearer_token ... ok
test tests::stale_if_match_returns_stable_error_and_current_etag ... ok
test tests::request_id_is_echoed_or_rejected_when_unsafe ... ok
test tests::v1_routes_reject_requests_without_a_bearer_token ... ok
test tests::identity_enrollment_lifecycle_is_exposed_to_authenticated_admins ... ok

test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/main.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet-11f2340eed34687b)

running 3 tests
test tests::stats_refuses_to_create_or_report_an_unavailable_database_as_empty ... ok
test tests::failed_present_reconciliation_is_counted_as_failed ... ok
test tests::stats_count_present_networks_endpoints_and_reconciliation_state ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/daemon.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnetd-23920e74fc22ea5c)

running 9 tests
test tests::complete_tls_configuration_is_accepted_for_remote_bind ... ok
test tests::partial_tls_configuration_is_rejected_even_on_loopback ... ok
test tests::loopback_keeps_http_as_the_default ... ok
test tests::remote_bind_requires_mutual_tls_configuration ... ok
test tests::token_file_accepts_one_trailing_line_ending ... ok
test tests::token_file_rejects_group_or_world_permissions ... ok
test tests::token_file_rejects_oversized_input ... ok
test tests::token_file_rejects_short_tokens ... ok
test tests::mutual_tls_rejects_clients_without_or_outside_the_configured_trust_chain ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)

running 15 tests
test cli_preserves_an_existing_root_interface_with_the_requested_name ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test cli_preserves_workload_route_when_remote_authorization_conflicts ... ignored, requires root, nftables, iproute2, wireguard-tools, and kernel WireGuard support
test cli_reconciles_encrypted_connectivity_between_router_namespaces ... ignored, requires root, nftables, iproute2, ping, wireguard-tools, and kernel WireGuard support
test cli_rolls_back_new_interface_when_wireguard_setup_cannot_start ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_ambiguous_ipv6_gateway_preserves_all_candidates ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_removes_only_tagged_ipv6_orphan ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_selector_ipv4_scope_preserves_gateway_and_removes_direct_route ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test route_ownership_selector_ipv6_object_on_another_device_stops_cleanup ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test rejects_symlink_to_protected_private_key ... ok
test accepts_owner_only_canonical_private_key ... ok
test rejects_missing_and_non_regular_private_key_files ... ok
test rejects_private_key_files_with_permissions_outside_mode_0600 ... ok
test rejects_invalid_private_key_contents ... ok
test rejects_invalid_network_membership_key_port_and_addresses ... ok

test result: ok. 6 passed; 0 failed; 9 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_controller-f1a90020d0b18cd5)

running 10 tests
test tests::checked_apply_rejects_missing_and_stale_revisions_without_mutating ... ok
test tests::endpoint_changes_advance_revision_and_leave_removal_tombstones ... ok
test tests::duplicate_endpoint_names_are_rejected ... ok
test tests::database_and_sidecar_files_are_owner_only ... ok
test tests::endpoint_revision_check_and_write_are_one_atomic_operation ... ok
test tests::endpoint_allocations_are_unique_and_reserve_gateway_address ... ok
test tests::network_cannot_be_recreated_until_deletion_is_acknowledged ... ok
test tests::network_deletion_preserves_a_revisioned_tombstone ... ok
test tests::reconciliation_status_preserves_last_success_and_clears_old_error ... ok
test tests::revisions_increase_when_configuration_is_applied ... ok

test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_core-9e241c4eb37ca277)

running 7 tests
test tests::rejects_duplicate_policy_names ... ok
test tests::rejects_overlapping_subnets ... ok
test tests::accepts_nested_non_overlapping_subnets ... ok
test tests::rejects_reserved_local_link_ranges ... ok
test tests::rejects_subnet_outside_network ... ok
test tests::rejects_uppercase_or_unsafe_names ... ok
test tests::validates_dns_domain_labels ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dataplane-f4fcd5d7a2a089b2)

running 2 tests
test linux::tests::linux_backend_repairs_a_partial_endpoint_link_after_restart ... ignored, requires root, iproute2, and nftables
test tests::router_namespace_name_preserves_existing_names ... ok

test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dns-c2ea98f9b78e06ec)

running 11 tests
test server::tests::malformed_datagrams_do_not_stop_the_server ... ok
test server::tests::tcp_rejects_frames_above_the_message_limit ... ok
test server::tests::startup_query_scope_nxdomain_nodata_and_shutdown ... ok
test tests::lifecycle_has_no_stale_answers_and_failed_update_is_atomic ... ok
test tests::identical_names_and_overlapping_ips_are_isolated ... ok
test server::tests::tcp_rejects_incomplete_and_invalid_frames_without_stopping_udp ... ok
test server::tests::oversized_answer_is_truncated_and_keeps_the_original_question ... ok
test server::tests::tcp_queries_are_network_scoped_and_match_udp_answers ... ok
test tests::teardown_and_forwarding_are_explicit ... ok
test tests::validates_names_and_zones ... ok
test server::tests::tcp_closes_connections_after_the_query_limit ... ok

test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.36s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_identity-224b0ab6ee12df04)

running 18 tests
test tests::enrollment_secret_is_not_stored ... ok
test tests::database_and_sidecars_are_owner_only ... ok
test tests::identity_can_join_multiple_networks_only_with_its_existing_key ... ok
test tests::duplicate_keys_and_overlapping_prefix_ownership_are_rejected ... ok
test tests::local_private_key_must_match_enrolled_public_key ... ok
test tests::enrollment_token_is_one_use_and_expired_tokens_stay_invalid ... ok
test tests::active_authorization_builds_dynamic_remote_peers ... ok
test tests::missing_or_revoked_local_membership_is_rejected ... ok
test tests::revoked_nodes_are_absent_from_overlay_authorization ... ok
test tests::malformed_stored_peer_prefix_conflicts_are_rejected_by_overlay_validation ... ok
test tests::overlapping_prefixes_are_rejected_within_one_network ... ok
test tests::legacy_schema_migration_preserves_memberships_in_explicit_scope ... ok
test tests::same_prefix_is_allowed_in_different_networks_with_isolated_peer_views ... ok
test tests::rotation_requires_the_expected_current_key ... ok
test tests::membership_persists_when_database_is_reopened ... ok
test tests::wrong_token_does_not_enroll_a_node ... ok
test tests::underlay_endpoint_rejects_unusable_addresses_and_unknown_nodes ... ok
test tests::stored_authorizations_are_normalized_and_explicit_addresses_retain_host_bits ... ok

test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-2f2e188bdbaa6528)

running 23 tests
test tests::conflicting_workload_destination_stops_before_any_backend_mutation ... ok
test tests::a_node_cannot_add_its_own_tunnel_key_as_a_remote_peer ... ok
test tests::ambiguous_deletion_selectors_stop_the_entire_batch ... ok
test tests::interface_and_peer_inputs_are_validated ... ok
test tests::deletion_selectors_include_expanded_ipv6_nexthop_objects ... ok
test tests::deletion_selectors_distinguish_ipv4_scope_and_type ... ok
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ignored, requires root, iproute2, wireguard-tools, and kernel WireGuard support
test tests::keys_require_canonical_base64_encoding_of_exactly_32_bytes ... ok
test tests::duplicate_and_overlapping_ownership_is_rejected ... ok
test tests::namespace_names_reject_command_argument_metacharacters ... ok
test tests::failed_endpoint_update_retains_current_peer_and_retries_in_place ... ok
test tests::overlapping_prefixes_are_allowed_in_independent_contexts ... ok
test tests::reconcile_is_idempotent_after_restart_inspection ... ok
test tests::legacy_ipv4_wildcard_metric_keeps_the_broader_ambiguity_check ... ok
test tests::reconcile_removes_stale_state_before_installing_authorized_route ... ok
test tests::route_inspection_accepts_named_and_numeric_connected_and_managed_rows ... ok
test tests::route_inspection_preserves_terminal_defaults_and_foreign_route_attributes ... ok
test tests::route_ownership_protects_hosts_in_independent_tables ... ok
test tests::reconcile_rotates_the_local_key_even_when_the_port_is_unchanged ... ok
test tests::route_ownership_protects_ipv4_tunnel_host_on_shared_subnet ... ok
test tests::reconcile_replaces_local_addresses_and_clears_a_stale_port ... ok
test tests::route_ownership_protects_ipv6_tunnel_host_on_shared_subnet ... ok
test tests::route_ownership_rejects_either_direction_of_protected_overlap ... ok

test result: ok. 22 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_agent

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_api

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_controller

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_core

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_dataplane

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_dns

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_identity

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests vnet_overlay

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### Workspace Clippy

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo clippy --locked --workspace --all-targets -- -D warnings
```

Exit code 0.

```text
    Checking vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Checking vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
    Checking vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
    Checking vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.19s
```

### Formatting

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo fmt --all -- --check
```

Exit code 0. The command produced no output.

### Diff check

```powershell
git diff --check
```

Exit code 0.

```text
warning: in the working copy of 'crates/cli/tests/overlay_connectivity.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/backend.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/tests.rs', LF will be replaced by CRLF the next time Git touches it
```

### Commit

```powershell
git diff --cached --check; if ($LASTEXITCODE -eq 0) { git commit -m "Match route deletion candidates by Linux address family" }
```

Exit code 0.

```text
[feature/manual-overlay-reconcile 4b4606a] Match route deletion candidates by Linux address family
 3 files changed, 214 insertions(+), 23 deletions(-)
```

## Final review fix wave

The production and test changes are in commit `dd1d7fff48d65612f565cdc4112aa304d5bde37a`, based on `81e5a6ee00eb3b661dc8e0225d2d548db1103740`. The project retains Apache-2.0 and the root-socket, tenant-router design.

### Findings and disposition

| Severity | Finding | Resolution and evidence |
| --- | --- | --- |
| Critical | IPv6 multipath cleanup | The planner and fresh delete check treat an inline multipath row with a matching destination, source, metric and device as a possible match for any sibling protocol. An actual coalesced gateway group retained its routes and the tagged direct route in the privileged test. |
| Critical | Cross-tenant credentials | SQLite schema 3 binds each key, including retired keys, to one node and network. Each membership stores its own UDP endpoint. The single-transaction migration keeps unambiguous bindings and endpoints and quarantines shared keys until scoped rotation. The API and CLI support explicit network selection. Two simultaneously running tenant pairs successfully carried traffic for identical workload addresses through distinct WireGuard peers and listeners. |
| Important | Interface ownership and socket placement | Creation in the verified host network namespace records the originating and target namespace inodes, owner, interface name, random alias, and target sysfs object inode in a root-owned receipt. Inspection and changes verify that evidence. A tenant-born interface was preserved. Invoking a root-socket configuration from a named network namespace was rejected. Operators must quiesce and decommission legacy unmarked tunnels on upgrade. |
| Important | Local tunnel addresses and workload routes | Host and connected destinations are checked even with an empty peer list, including foreign main/local-table routes when the overlay uses another table. Only matching address-derived kernel routes are exempt. |
| Important | Revocation during conflicting updates | Peer removal precedes route preflight and ambiguity checks. Local self-revocation with the enrolled credential removes the owned interface, even when a different interface name is supplied. A permitted workload ping stopped after revocation while a conflicting foreign route survived. |
| Important | Reordered concurrent reconciles | The CLI acquires a router-scoped flock before obtaining the authorization applied to the kernel and holds it through completion. Dataplane reconcile, endpoint removal and namespace destruction take the same lock. A two-process test paused an older invocation after authorization read, revoked the identity, and verified that the second invocation waited and then closed the tunnel. |
| Important | Family-specific deletion matching | IPv4 checks DSCP, the first inline nexthop, and excludes nexthop objects with an output-interface selector. IPv6 matches the source prefix and counts nexthop objects even when their expanded device differs. Legacy IPv4 metric zero still considers competing metrics and retains the broader scope/type safeguard. Existing exact deletion and fresh reinspection are retained. |
| Important | Secondary IPv4 addresses | Reinspect after each address removal. Skip secondaries Linux already removed and reinstall missing desired addresses in the same call. The kernel test disabled secondary promotion and retained the desired secondary. |
| Important | Concurrent external route additions | Reinspect overlaps before each address or route addition. Documented the shared writer lock and its lifetime. Independent netlink writers can race both addition and deletion. Exclusive exact-prefix creation cannot atomically exclude a competing prefix of another length. |
| Minor | Zero WireGuard key | The private-key constructor rejects the all-zero sentinel before interface or peer changes. A protected key-file CLI test exercised the error. |

The Linux v6.18 selector decisions follow the IPv4 trie and nexthop matcher and the IPv6 route deletion and sibling removal paths. iproute2 renders the source selector separately from the preferred source. [IPv4 trie](https://github.com/torvalds/linux/blob/v6.18/net/ipv4/fib_trie.c#L1592-L1635), [IPv4 nexthop matching](https://github.com/torvalds/linux/blob/v6.18/net/ipv4/fib_semantics.c#L847-L895), [IPv6 sibling removal](https://github.com/torvalds/linux/blob/v6.18/net/ipv6/route.c#L3742-L3807), [IPv6 deletion](https://github.com/torvalds/linux/blob/v6.18/net/ipv6/route.c#L3869-L3945), [iproute2 output](https://github.com/iproute2/iproute2/blob/v6.19.0/ip/iproute.c#L807-L841).

### Verification scope

Verification ran locally under Ubuntu WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`, iproute2 6.19.0. Hosted CI was not run. The workspace passed 114 tests and skipped 17 privileged tests by default. All 17 privileged tests passed as root. Both CI shell integrations passed locally. Physical multi-host operation and the remaining acceptance and control-plane milestones are recorded in `docs/IMPLEMENTATION_STATUS.md`.

The isolation guarantee assumes an authoritative identity catalog for the memberships managed on a host, distinct credentials provisioned for each membership across participating hosts, and coordinated privileged writers. Legacy unmarked interfaces require explicit operator decommissioning because their creation history cannot be recovered safely. No review finding remains open under these operating requirements.

### Commands and captured output

The initial unit and key-file regressions ran before production changes. The initial privileged concurrency regression held the documented lock from another process. Its final form runs two competing reconciles. The selector matrix was also run independently against an archive of the exact base commit so each mismatched selector was visible in one result. The command excerpts below retain failure assertions and test summaries. Intermediate debugging identified that Linux uses the primary address as the preferred source on secondary host routes.

During implementation, the legacy API lifecycle fixture expected a second network to accept the first network's key. It now enrolls the second network with a distinct credential. The final privileged runs also use vNET-created interfaces for the route-ownership fixtures. The separate foreign-interface fixture asserts that a pre-existing tenant tunnel stays intact.

#### Initial unprivileged regressions

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked --workspace --no-fail-fast final_
```

Exit code 1.

```text
test final_rejects_private_key_removal_sentinel ... FAILED
expected "all-zero", got Error: local private key does not match the enrolled tunnel key
test result: FAILED. 0 passed; 1 failed; 4 ignored; 0 measured; 15 filtered out; finished in 0.01s
test tests::final_memberships_isolate_keys_for_overlapping_tenants ... FAILED
assertion failed: matches!(store.enroll(&token.secret,blue,100),Err(IdentityError::DuplicateKey))
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.00s
test tests::final_delete_selector_equivalence ... FAILED
test tests::final_local_addresses_respect_workload_hosts_and_subnets ... FAILED
test tests::final_install_rechecks_overlaps ... FAILED
test tests::final_revocation_survives_conflicting_route ... FAILED
assertion `left == right` failed: {"nexthops":[{"dev":"other"},{"dev":"vnet42"}],"protocol":99}
  left: false
 right: true
assertion failed: matches!(reconcile(&mut b,&desired),Err(ReconcileError::RouteConflict(_)))
assertion failed: reconcile(&mut b, &desired).is_err()
assertion failed: b.state.peers.is_empty()
test result: FAILED. 0 passed; 4 failed; 0 ignored; 0 measured; 23 filtered out; finished in 0.00s
```

#### Initial privileged regressions

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde final_ --ignored --test-threads=1
```

Exit code 1.

```text
running 4 tests
test final_preserves_unowned_tenant_interface ... FAILED
test final_reconcile_reads_authorization_after_network_writer_unlocks ... reconciled WireGuard overlay for serialize-110553
FAILED
test final_secondary_converges_and_self_revocation_closes_tunnel ... FAILED
test final_self_revocation_closes_owned_tunnel ... FAILED

failures:

---- final_preserves_unowned_tenant_interface stdout ----

thread 'final_preserves_unowned_tenant_interface' (110554) panicked at crates/cli/tests/overlay_connectivity.rs:123:5:
assertion failed: !output.status.success()
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- final_reconcile_reads_authorization_after_network_writer_unlocks stdout ----

thread 'final_reconcile_reads_authorization_after_network_writer_unlocks' (110576) panicked at crates/cli/tests/overlay_connectivity.rs:1219:5:
reconciliation bypassed the active writer

---- final_secondary_converges_and_self_revocation_closes_tunnel stdout ----

thread 'final_secondary_converges_and_self_revocation_closes_tunnel' (110607) panicked at crates/cli/tests/overlay_connectivity.rs:1167:5:
"/home/imattas/.cache/vnet-overlay-reconcile-target/debug/vnet" "--db" "/tmp/vnet-overlay-test-110553-2/secondary.db" "overlay" "reconcile" "--network" "secondary-110553" "--identity" "local" "--private-key-file" "/tmp/vnet-overlay-test-110553-2/local.key" "--address" "192.0.2.2/24" "--listen-port" "51820" failed:
Error: overlay backend failed: network command failed: Error: ipv4: Address not found.

Caused by:
    network command failed: Error: ipv4: Address not found.


---- final_self_revocation_closes_owned_tunnel stdout ----

thread 'final_self_revocation_closes_owned_tunnel' (110641) panicked at crates/cli/tests/overlay_connectivity.rs:1187:5:
assertion failed: router.exec("wg", &["show", "interfaces"]).trim().is_empty()


failures:
    final_preserves_unowned_tenant_interface
    final_reconcile_reads_authorization_after_network_writer_unlocks
    final_secondary_converges_and_self_revocation_closes_tunnel
    final_self_revocation_closes_owned_tunnel

test result: FAILED. 0 passed; 4 failed; 0 ignored; 0 measured; 16 filtered out; finished in 0.82s
```

#### Complete selector comparison on the base

```powershell
@'
import subprocess, tempfile, zipfile
from pathlib import Path
with tempfile.TemporaryDirectory(prefix="vnet-selector-base-") as tmp:
    base=Path(tmp)
    archive=base / "base.zip"
    subprocess.run(["git","archive","--format=zip","--output="+str(archive),"81e5a6ee00eb3b661dc8e0225d2d548db1103740"],check=True)
    with zipfile.ZipFile(archive) as source:
        source.extractall(base)
    path=Path("crates/overlay/src/tests.rs")
    live=path.read_text()
    start=live.index("fn final_delete_selector_equivalence()")
    end=live.index("#[test]",start)
    with (base/path).open("a") as tests:
        tests.write("\n#[test]\n"+live[start:end])
    linux="/mnt/"+base.drive[0].lower()+base.as_posix()[2:]
    result=subprocess.run(["wsl","-d","Ubuntu","--cd",linux,"--","env","CARGO_TARGET_DIR=/home/imattas/.cache/vnet-final-selector-base-target","cargo","test","--locked","-p","vnet-overlay","final_delete_selector_equivalence"])
    raise SystemExit(result.returncode)
'@ | python -
```

Exit code 1.

```text
running 1 test
test tests::final_delete_selector_equivalence ... FAILED

failures:

---- tests::final_delete_selector_equivalence stdout ----

thread 'tests::final_delete_selector_equivalence' (132269) panicked at crates/overlay/src/tests.rs:831:5:
mismatched deletion selectors: [Object {"nexthops": Array [Object {"dev": String("other")}, Object {"dev": String("vnet42")}], "protocol": Number(99)}, Object {"dev": String("vnet42"), "from": String("fd01::/64")}, Object {"dev": String("vnet42"), "tos": String("0x10")}, Object {"dev": String("vnet42"), "nhid": Number(7)}, Object {"nexthops": Array [Object {"dev": String("other")}, Object {"dev": String("vnet42")}]}]
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    tests::final_delete_selector_equivalence

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 23 filtered out; finished in 0.00s

error: test failed, to rerun pass `-p vnet-overlay --lib`
```

#### Root namespace attestation regression

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde cli_rolls_back_new_interface --ignored
```

Exit code 1.

```text
running 1 test
test cli_rolls_back_new_interface_when_wireguard_setup_cannot_start ... FAILED

failures:

---- cli_rolls_back_new_interface_when_wireguard_setup_cannot_start stdout ----

thread 'cli_rolls_back_new_interface_when_wireguard_setup_cannot_start' (118946) panicked at crates/cli/tests/overlay_connectivity.rs:123:5:
assertion failed: !output.status.success()
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    cli_rolls_back_new_interface_when_wireguard_setup_cannot_start

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 21 filtered out; finished in 0.10s
```

#### Cross-table address reservation regression

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked -p vnet-overlay final_local_address_protects_other_kernel_tables
```

Exit code 1.

```text
Compiling vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 2.29s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-cb6261280a17443b)

running 1 test
test tests::final_local_address_protects_other_kernel_tables ... FAILED

failures:

---- tests::final_local_address_protects_other_kernel_tables stdout ----

thread 'tests::final_local_address_protects_other_kernel_tables' (129047) panicked at crates/overlay/src/tests.rs:157:9:
{"dst":"10.1.2.0/24","table":"main","dev":"vnet42","protocol":"kernel","scope":"link","metric":77,"prefsrc":"10.1.2.2"}
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    tests::final_local_address_protects_other_kernel_tables

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 27 filtered out; finished in 0.00s

error: test failed, to rerun pass `-p vnet-overlay --lib`
```

#### Observed secondary host routes

```powershell
@'
set -eu
ns="vnet-address-check-$$"
ip netns add "$ns"
trap 'ip netns del "$ns"' EXIT
ip -n "$ns" link add testdev type wireguard
ip -n "$ns" link set testdev up
ip -n "$ns" addr add 192.0.2.1/24 dev testdev
ip -n "$ns" addr add 192.0.2.2/24 dev testdev
ip -n "$ns" -N -d -j -4 route show table all
'@ | wsl -d Ubuntu -u root -- bash -c 'tr -d "\r" | bash'
```

Exit code 0.

```text
[{"type":"1","dst":"192.0.2.0/24","dev":"testdev","table":"254","protocol":"2","scope":"253","prefsrc":"192.0.2.1","flags":[]},{"type":"2","dst":"192.0.2.1","dev":"testdev","table":"255","protocol":"2","scope":"254","prefsrc":"192.0.2.1","flags":[]},{"type":"2","dst":"192.0.2.2","dev":"testdev","table":"255","protocol":"2","scope":"254","prefsrc":"192.0.2.1","flags":[]},{"type":"3","dst":"192.0.2.255","dev":"testdev","table":"255","protocol":"2","scope":"253","prefsrc":"192.0.2.1","flags":[]}]
```

#### Final workspace tests

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo test --locked --workspace
```

Exit code 0.

```text
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_agent-8f8982d48c31f776)
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
     Running unittests src/main.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_agent-16a746c3a89a63bd)
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_api-397e612f40670e2c)
test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
     Running unittests src/main.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet-11f2340eed34687b)
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running unittests src/daemon.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnetd-23920e74fc22ea5c)
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
     Running tests/overlay_connectivity.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde)
test final_concurrent_reconciliations_read_authorization_in_writer_order ... ignored, requires root, iproute2 and WireGuard
test final_ipv6_mixed_protocol_multipath_is_preserved ... ignored, requires root, iproute2 and WireGuard
test final_preserves_unowned_tenant_interface ... ignored, requires root, iproute2 and WireGuard
test final_secondary_converges ... ignored, requires root, iproute2 and WireGuard
test final_self_revocation_closes_owned_tunnel ... ignored, requires root, iproute2 and WireGuard
test final_two_overlapping_tenants_and_conflicted_peer_revocation ... ignored, requires root, nftables, ping, iproute2 and WireGuard
test final_rejects_private_key_removal_sentinel ... ok
test result: ok. 7 passed; 0 failed; 15 ignored; 0 measured; 0 filtered out; finished in 0.04s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_controller-f1a90020d0b18cd5)
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_core-9e241c4eb37ca277)
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dataplane-f4fcd5d7a2a089b2)
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dns-c2ea98f9b78e06ec)
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.32s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_identity-224b0ab6ee12df04)
test tests::final_v2_migration_quarantines_shared_keys_and_preserves_unambiguous_members ... ok
test tests::final_memberships_isolate_keys_for_overlapping_tenants ... ok
test result: ok. 19 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
     Running unittests src/lib.rs (/home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-2f2e188bdbaa6528)
test tests::final_local_address_protects_other_kernel_tables ... ok
test tests::final_install_rechecks_overlaps ... ok
test tests::final_local_addresses_respect_workload_hosts_and_subnets ... ok
test tests::final_revocation_survives_conflicting_route ... ok
test tests::final_delete_selector_equivalence ... ok
test result: ok. 27 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

#### Privileged CLI suite

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/overlay_connectivity-aeac29c746b27fde --ignored --test-threads=1
```

Exit code 0.

```text
running 15 tests
test cli_preserves_an_existing_root_interface_with_the_requested_name ... ok
test cli_preserves_workload_route_when_remote_authorization_conflicts ... ok
test cli_reconciles_encrypted_connectivity_between_router_namespaces ... ok
test cli_rolls_back_new_interface_when_wireguard_setup_cannot_start ... ok
test final_concurrent_reconciliations_read_authorization_in_writer_order ... reconciled WireGuard overlay for serialize-140089
ok
test final_ipv6_mixed_protocol_multipath_is_preserved ... ok
test final_preserves_unowned_tenant_interface ... ok
test final_secondary_converges ... ok
test final_self_revocation_closes_owned_tunnel ... ok
test final_two_overlapping_tenants_and_conflicted_peer_revocation ... ok
test route_ownership_ambiguous_ipv6_gateway_preserves_all_candidates ... ok
test route_ownership_ambiguous_legacy_ipv4_preserves_all_candidates ... ok
test route_ownership_removes_only_tagged_ipv6_orphan ... ok
test route_ownership_selector_ipv4_scope_preserves_gateway_and_removes_direct_route ... ok
test route_ownership_selector_ipv6_object_on_another_device_stops_cleanup ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 7 filtered out; finished in 12.05s
```

#### Privileged overlay suite

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_overlay-2f2e188bdbaa6528 --ignored
```

Exit code 0.

```text
running 1 test
test tests::linux_backend_establishes_encrypted_connectivity_between_namespaces ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 27 filtered out; finished in 1.66s
```

#### Privileged dataplane suite

```powershell
wsl -d Ubuntu -u root -- /home/imattas/.cache/vnet-overlay-reconcile-target/debug/deps/vnet_dataplane-f4fcd5d7a2a089b2 --ignored
```

Exit code 0.

```text
running 1 test
test linux::tests::linux_backend_repairs_a_partial_endpoint_link_after_restart ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 1.06s
```

#### Local network integration

```powershell
wsl -d Ubuntu -u root -- bash -c 'bash <(sed "s/\r$//" tests/integration/local_network.sh) /home/imattas/.cache/vnet-overlay-reconcile-target/debug/vnet'
```

Exit code 0.

```text
local namespace integration passed (IPv4/IPv6 TCP and ICMP allow, overlapping-network isolation, IPv4/IPv6 anti-spoofing, deny precedence, no default egress, process and signal cleanup)
```

#### Private DNS integration

```powershell
wsl -d Ubuntu -u root -- bash -c 'bash <(sed "s/\r$//" tests/integration/private_dns.sh) /home/imattas/.cache/vnet-overlay-reconcile-target/debug/vnet'
```

Exit code 0.

```text
private DNS integration passed (UDP/TCP, IPv4/IPv6 namespace resolvers, lifecycle, overlapping-network scope)
```

#### Formatting

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo fmt --all -- --check
```

Exit code 0.
The command produced no output.

#### Clippy

```powershell
wsl -d Ubuntu -- env CARGO_TARGET_DIR=/home/imattas/.cache/vnet-overlay-reconcile-target cargo clippy --locked --workspace --all-targets -- -D warnings
```

Exit code 0.

```text
Blocking waiting for file lock on package cache
    Blocking waiting for file lock on package cache
    Blocking waiting for file lock on build directory
    Checking vnet-overlay v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/overlay)
    Checking vnet-identity v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/identity)
    Checking vnet-api v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/api)
    Checking vnet-cli v0.1.0 (/mnt/c/Users/imattas/.codex/worktrees/vnet-cross-host-overlay/vNET/crates/cli)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 5.28s
```

#### Whitespace check

```powershell
git diff --check
```

Exit code 0.

```text
warning: in the working copy of 'crates/api/src/lib.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/cli/src/main.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/cli/tests/overlay_connectivity.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/dataplane/src/lib.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/identity/src/lib.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/backend.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/config.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/reconcile.rs', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'crates/overlay/src/tests.rs', LF will be replaced by CRLF the next time Git touches it
```

#### Implementation commit

```powershell
git diff --cached --check
if ($LASTEXITCODE -eq 0) { git commit -m "Isolate overlay membership credentials and serialize safe route reconciliation" }
```

Exit code 0.

```text
[feature/manual-overlay-reconcile dd1d7ff] Isolate overlay membership credentials and serialize safe route reconciliation
 13 files changed, 1308 insertions(+), 268 deletions(-)
 create mode 100644 crates/overlay/src/backend/ownership.rs
```
