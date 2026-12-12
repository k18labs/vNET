# Docker plugin CI acceptance plan

## Goal

Run the existing Docker Engine remote network and IPAM plugin acceptance on every GitHub Actions change so the supported container integration stays covered by hosted CI.

## Scope

- Reuse `tests/integration/docker_plugin.sh` without changing its driver contract.
- Add an isolated rootful Docker Engine job on Ubuntu hosted Linux, including Docker daemon readiness and required networking tools.
- Build `vnet` and `vnet-helper`, run the acceptance as root, and publish the verified CI coverage in implementation status.
- Keep all project files Apache-2.0 and do not alter unrelated user files.

## Acceptance

- A fresh GitHub Actions run passes the Docker plugin job.
- The job exercises Docker network creation, IPAM allocation, container attachment, endpoint DNS metadata and resolution, allowed TCP/8080 and denied TCP/8081.
- The harness removes its test containers, network, helper and sockets even on failure.
- Existing Rust, Linux networking, libvirt, packaging, CodeQL and code-scanning checks remain green.

## Steps

1. Inspect the current workflow, fixture prerequisites and runner Docker service behavior.
2. Add a dedicated CI job that starts or verifies rootful Docker, builds the binaries and runs the existing fixture.
3. Update `docs/IMPLEMENTATION_STATUS.md` to distinguish previous local acceptance from ongoing hosted CI coverage.
4. Run local syntax/diff checks, push the change, observe the full PR suite, and fix any hosted-environment failures.

## Current status

- [x] Step 1: Confirmed the fixture uses Docker CLI, curl, Python 3, and existing local plugin sockets; Ubuntu 24.04 hosted runners provide rootful Docker Engine, started and checked by the job.
- [x] Step 2: Added the dedicated `docker-plugin` job to `.github/workflows/ci.yml`.
- [x] Step 3: Updated the implementation status to document the hosted acceptance job.
- [x] Step 4: Local YAML/shell syntax and whitespace checks passed. The `docker-plugin`, `libvirt-vm`, `linux-network`, `package-deb`, `rust`, CodeQL and code-scanning checks all passed on hosted run `48694545659` / `48694546571` at commit `e914474`.

## Constraints and known limits

- The acceptance covers supported local rootful Docker Engine only. Swarm, rootless Docker, dual-stack networks and published ports remain unsupported.
- Do not require physical hosts, modify host-wide firewall settings, or download unpinned workload images in the fixture.
