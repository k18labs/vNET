# Linux Kernel Feature Acceptance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove local helper and cross-process DNS on SO_PEERPIDFD-capable QEMU guests, and prove namespace/veth crash recovery across supported Debian and Ubuntu guest kernels for IPv4 and IPv6.

**Architecture:** Extend the existing two-guest QEMU acceptance. Build one dataplane test harness on Ubuntu 22.04 (glibc 2.35), enforce the glibc symbol ceiling, checksum and package it while preserving executable mode, then pass the exact downloaded binary to each matrix guest. Stage it in a root-owned guest directory. Run capability-independent namespace/veth recovery tests in every guest A; keep packaged-helper and cross-process DNS tests restricted to capable guest kernels.

**Tech Stack:** Bash, GitHub Actions, Rust test harness, QEMU, Ubuntu 24.04.

**Spec:** [2026-12-11-kernel-feature-acceptance-design.md](../specs/2026-12-11-kernel-feature-acceptance-design.md)

## Global Constraints

- The QEMU guest must report `SO_PEERPIDFD` available before running helper/DNS tests.
- Older kernels must continue to fail closed; no `SO_PEERCRED`/`pidfd_open` fallback.
- Physical-host acceptance remains unclaimed.
- Use an exact host-built test binary path and root-owned, non-writable guest workdir.

## Review Focus

- The test harness path must be explicit and validated before guest startup; do not guess among executables.
- Helper/DNS acceptance runs once on Ubuntu 24.04/IPv4. The recovery-only tests run in all six distro/family entries.
- Guest scripts and binaries must be staged without weakening their permissions or the existing cleanup trap.
- The shared QEMU binary must not reference GLIBC symbols newer than 2.35; every matrix consumer verifies the packaged SHA-256 before execution.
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

### Task 3: Expand kernel-independent crash recovery across the QEMU matrix

**Files:**
- Modify: `.github/workflows/ci.yml`
- Modify: `tests/integration/qemu_remote_peering.sh`
- Modify: `tests/integration/qemu/remote_peering_guest.sh`
- Modify: `docs/IMPLEMENTATION_STATUS.md`

- [x] Build and validate the exact dataplane test binary in all six matrix jobs.
- [x] Add a recovery-only guest mode for the two namespace-placeholder tests and staged-veth recovery test; do not invoke helper or DNS-owner tests in this mode.
- [x] Keep the Ubuntu 24.04/IPv4 capability-dependent helper/DNS acceptance intact.
- [x] Run the full six-job GitHub Actions matrix, record kernel and filter outcomes, and update the implementation status. Push run [48949479827](https://github.com/k18labs/vNET/actions/runs/48949479827) and PR run [48949485008](https://github.com/k18labs/vNET/actions/runs/48949485008) passed. Recovery-only mode passed on all six guests (Linux 5.15.0-25, 6.1.0-50, and 6.8.0-31); Ubuntu 24.04/IPv4 additionally passed the privileged helper and cross-process DNS lifecycle cases.

### Task 4: Add Debian 13/Linux 6.12 kernel acceptance

- [x] Add Debian 13/Trixie to the guest selector and IPv4/IPv6 QEMU matrix.
- [x] Require capability-independent crash recovery on both Debian 13 family entries; require `SO_PEERPIDFD` and run packaged helper/DNS-owner acceptance on Debian 13 IPv4.
- [x] Validate shell, YAML and distribution mapping locally, then run the full hosted CI matrix and record the observed Debian 13 kernel/tool versions. Push run [48956003124](https://github.com/k18labs/vNET/actions/runs/48956003124) passed all eight distro/family jobs. PR run [48956008402](https://github.com/k18labs/vNET/actions/runs/48956008402) passed all eight jobs after an isolated retry of the intermittent Ubuntu 22.04/IPv6 suspend case ([retry job](https://github.com/k18labs/vNET/actions/runs/48956008402/job/150585740241)). Debian 13 guests reported Linux `6.12.117+deb13-amd64`, nftables `1.1.3-1`, iproute2 `6.15.0-1`, and QEMU `8.2.2`; IPv4 also passed helper, cross-process DNS-owner, and all three restart-recovery filters.
- [x] Update the compatibility evidence and push the completed matrix expansion.

### Task 5: Cover partial endpoint-link recovery in the guest matrix

- [x] Add `linux_backend_repairs_a_partial_endpoint_link_after_restart` to the exact recovery-filter preflight and guest execution loop.
- [x] Validate the guest script with Git Bash, parse the workflow YAML, and run `git diff --check`.
- [x] Run all four exact namespace/veth recovery filters in privileged Docker on WSL2 Linux `6.18.58.1` (iproute2 `6.1.0`, nftables `1.0.9`); each passed.
- [x] Run the hosted QEMU matrix on the follow-up commit and record its outcome. Run [48964572518](https://github.com/k18labs/vNET/actions/runs/48964572518) passed all jobs on attempt 2. The only attempt-1 failure was Ubuntu 24.04/IPv6: its guest completed the recovery filters and peering setup, then failed to return from QEMU RTC suspend. The isolated retry completed IPv6 systemd suspend fencing, reboot fencing, and encrypted recovery; the Ubuntu 24.04/IPv6 job passed. All four recovery filters were included in the matrix preflight and guest run.

### Task 6: Exercise firewall quarantine and retry across guest kernels

- [x] Add `linux_backend_quarantines_on_staging_and_activation_failures` to the exact recovery-filter preflight and guest execution loop. It injects link, nftables, sysctl-disable, sysctl-activation, and rollback failures; verifies forwarding remains disabled or an emergency drop chain is installed; checks host forwarding is unchanged; and retries guarded cases to convergence.
- [x] Run the exact ignored filter in privileged Ubuntu 24.04 Docker on WSL2; all five injected failure cases passed. Parse the workflow YAML, check the guest shell with Git Bash, confirm the filter exists in the Linux test binary, and run `git diff --check`.
- [x] Run the hosted QEMU matrix on the follow-up commit and record outcomes for all eight distribution/family entries. [Run 48973664653](https://github.com/k18labs/vNET/actions/runs/48973664653) passed all 14 jobs. Each of the eight guest logs contains `LOCAL_ACCEPTANCE_PASS linux::tests::linux_backend_quarantines_on_staging_and_activation_failures`; all eight guest jobs completed successfully.

### Task 7: Make the QEMU harness portable to the oldest tested glibc

- [x] Build the dataplane test executable once on Ubuntu 22.04, assert the builder glibc version and reject ELF GLIBC symbols above 2.35.
- [x] Preserve executable mode in a tar archive, publish its SHA-256, and require every guest job to verify the checksum and executable bit before running it.
- [x] Run all eight Debian/Ubuntu IPv4/IPv6 QEMU jobs with the same binary; [run 48992282202](https://github.com/k18labs/vNET/actions/runs/48992282202) passed all eight guest jobs and all standard jobs. The uploaded harness SHA-256 is `e80dbadd43acf1b15dafb75bf4fdeb3485f63df7a59a950c4281557c3461f650`; the artifact verified after download and the 2.35 GLIBC symbol ceiling passed. The implementation status and design ledger record the result.
