# Linux Kernel Feature Acceptance Design

**Status:** Approved for implementation under the active vNET build goal
**Date:** 2026-12-11

## Intent

Exercise vNET's local privileged helper, cross-process DNS owner, and dataplane restart recovery on an actual Linux 6.8 guest where `SO_PEERPIDFD` is available. Current QEMU acceptance verifies the capability but runs these privileged cases only on the newer host kernel.

## Approaches

1. Extend the existing QEMU peering fixture for Ubuntu 24.04 and IPv4. This reuses the packaged guest, SSH transport, and kernel capability check, at the cost of slightly longer execution for one matrix entry. **Selected:** it provides real Linux 6.8 evidence with no duplicate guest harness.
2. Add a separate single-guest QEMU fixture. This isolates helper and DNS acceptance but duplicates boot, package, network, and cleanup machinery.
3. Keep the current native-runner tests. This adds no QEMU runtime but does not verify behavior on the stated 6.8 kernel.

## Goals

- Run `tests/integration/privileged_helper.sh` against the packaged CLI and helper inside the Ubuntu 24.04 guest.
- Run existing ignored DNS-owner lifecycle and namespace/veth crash-recovery tests from a host-built dataplane test binary inside that guest.
- Keep privileged-helper and cross-process DNS acceptance once on the Ubuntu 24.04 / IPv4 QEMU entry, after asserting `SO_PEERPIDFD` is available.
- Run the namespace-placeholder and staged-veth restart-recovery tests on every Debian 12/Linux 6.1, Ubuntu 22.04/Linux 5.15, and Ubuntu 24.04/Linux 6.8 QEMU matrix entry, for both workload families. These dataplane recovery checks do not use the helper or cross-process DNS owner.
- Record guest kernel, tool versions, source revision and test outcomes.
- Build one exact dataplane test executable on Ubuntu 22.04 (glibc 2.35), enforce a GLIBC symbol ceiling of 2.35, and reuse that checksummed artifact across every QEMU guest entry. This keeps guest acceptance independent of the newer hosted runner's libc while making the binary identical across the matrix.

## Constraints and non-goals

- Do not add a `SO_PEERCRED`/`pidfd_open` fallback. Older kernels must continue to report unsupported helper and cross-process DNS operations and fail closed.
- Do not change production networking behavior or claim physical-host acceptance.
- Use an explicitly discovered and passed test-binary path; never select an arbitrary executable from `target`.
- Run scripts from a root-owned, non-writable guest working directory.

## Acceptance

- Ubuntu 24.04 QEMU guest reports `SO_PEERPIDFD` available before these tests run.
- Packaged helper acceptance passes, including crash/restart recovery and host networking invariance.
- DNS owner lifecycle and the selected placeholder/staged-veth recovery tests pass in the guest kernel.
- Ubuntu 22.04 and Debian 12 behavior remains unchanged and explicitly fail-closed for the unavailable capability.
- All eight guest/kernel/family entries pass the recovery-only filters; capable Ubuntu 24.04 and Debian 13 IPv4 guests also run the additional helper and DNS tests.
- The shared test artifact retains executable mode through a tar archive, passes SHA-256 verification after download, and passes all eight IPv4/IPv6 guest matrix entries.
- Existing QEMU peering/suspend acceptance remains green.
