# Linux Kernel Feature Acceptance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove local helper, cross-process DNS, and dataplane restart behavior on an Ubuntu 24.04 QEMU guest running Linux 6.8.

**Architecture:** Extend the existing two-guest QEMU acceptance only for its Ubuntu 24.04/IPv4 matrix entry. Build the dataplane test harness on the host, pass its exact path to the runner, stage the package helper scripts and binary in a root-owned guest directory, then run the existing privileged tests before remote peering begins.

**Tech Stack:** Bash, GitHub Actions, Rust test harness, QEMU, Ubuntu 24.04.

**Spec:** [2026-12-11-kernel-feature-acceptance-design.md](../specs/2026-12-11-kernel-feature-acceptance-design.md)

## Global Constraints

- The QEMU guest must report `SO_PEERPIDFD` available before running helper/DNS tests.
- Older kernels must continue to fail closed; no `SO_PEERCRED`/`pidfd_open` fallback.
- Physical-host acceptance remains unclaimed.
- Use an exact host-built test binary path and root-owned, non-writable guest workdir.

## Review Focus

- The test harness path must be explicit and validated before guest startup; do not guess among executables.
- QEMU additions must run once, not once per workload family or unsupported-kernel distro.
- Guest scripts and binaries must be staged without weakening their permissions or the existing cleanup trap.
- A failure in helper/DNS acceptance must preserve guest diagnostics and fail the matrix entry.

---

### Task 1: Stage exact local acceptance artifacts into the capable guest

**Files:**
- Modify: `.github/workflows/ci.yml`
- Modify: `tests/integration/qemu_remote_peering.sh`
- Modify: `tests/integration/qemu/remote_peering_guest.sh`

**Interfaces:**
- CI sets `VNET_QEMU_DATAPLANE_TEST_BIN` to the exact executable produced by `cargo test --locked -p vnet-dataplane --lib --no-run` for Ubuntu 24.04 / IPv4 only.
- QEMU runner validates that path, then stages `tests/integration/privileged_helper.sh`, its sibling `helper_workload.py`, and the test binary into `/var/tmp/vnet-acceptance` in guest A.
- Guest check accepts an optional local-acceptance mode only when `SO_PEERPIDFD` reports `[ok]`.

- [x] **Step 1: Add host-side path and matrix-selection checks**; the Ubuntu 24.04/IPv4 entry builds and exports one exact executable path, other matrix entries do not build it.
- [x] **Step 2: Run workflow/script syntax and selection checks**; verify the test executable is selected by path and rejected when absent. The Linux executable was built and all four exact test filters were verified.
- [x] **Step 3: Stage the helper fixture and dataplane test binary** into a root-owned mode-0755 guest directory and print their SHA-256 values.
- [x] **Step 4: Commit artifact staging.** `6aef958`.

### Task 2: Execute kernel-feature-gated recovery acceptance

**Files:**
- Modify: `tests/integration/qemu_remote_peering.sh`
- Modify: `tests/integration/qemu/remote_peering_guest.sh`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

**Interfaces:**
- Run the existing privileged helper acceptance with `/usr/bin/vnet` and `/usr/sbin/vnet-helper` from the installed Debian package.
- Run the exact test binary's ignored tests for `cross_process_dns_owner_lifecycle`, `ensure_namespace_recovers_an_interrupted_empty_placeholder`, `remove_endpoint_recovers_an_interrupted_empty_placeholder`, and `linux_backend_recovers_veth_ends_moved_before_rename_after_restart`.
- Keep this positive acceptance inside the Ubuntu 24.04 / IPv4 QEMU entry only.

- [x] **Step 1: Add a test that asserts the exact guest capability and test filters** before execution. The guest requires `SO_PEERPIDFD` before entering local acceptance; CI lists the exact built test harness and fails if any selected filter is missing.
- [x] **Step 2: Run QEMU syntax/selection tests and confirm the missing-capability/missing-binary cases fail before mutation.** Bash syntax and distribution mapping pass; test filter names were verified from the Linux test binary. The runner validates the exact binary before creating the fixture directory, and guest capability/artifact checks precede local acceptance.
- [x] **Step 3: Run helper, DNS-owner, namespace and staged-veth recovery cases in the guest; preserve useful diagnostics on failure.** Ubuntu 24.04 QEMU/Linux 6.8 passed with `[ok] SO_PEERPIDFD`. Installed helper acceptance reported `privileged helper integration passed (workload relay, exec locking, disconnect, recovery, reconciliation, unchanged host forwarding/firewall)`. Exact ignored filters passed: `linux::tests::dns_process::cross_process_dns_owner_lifecycle`, `linux::tests::ensure_namespace_recovers_an_interrupted_empty_placeholder`, `linux::tests::remove_endpoint_recovers_an_interrupted_empty_placeholder`, and `linux::tests::linux_backend_recovers_veth_ends_moved_before_rename_after_restart`. Guest diagnostics were retained in the SSH log.
- [x] **Step 4: Record kernel/package versions, source revision, binary hashes and passing commands in implementation status.** `docs/IMPLEMENTATION_STATUS.md` records Linux `6.8.0-31-generic`, QEMU 8.2.2, exact networking package versions, source revision `4341f186516fb7537b5c99dfc688640b3429f118`, rootfs digest, and hashes of both staged acceptance artifacts and test binary.
- [x] **Step 5: Run the full Ubuntu 24.04/IPv4 QEMU acceptance and existing relevant syntax/tests; commit and push the completed coverage.** The Ubuntu 24.04/IPv4 job passed on workflow run `48886306439`; the duplicate PR run `48886314516` passed the entire six-job distro/family QEMU matrix, including Ubuntu 24.04 IPv4 and IPv6. Newer CI runs are validating follow-up benchmark changes.
