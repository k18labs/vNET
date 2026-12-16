# Network Authoring and Inventory Plan

**Status:** Complete
**Date:** 2026-12-15

## Goal

Implement the documented incremental network creation and subnet authoring commands, and expose typed revisioned reads for subnet and gateway intent. Reuse existing validation, desired-state revisions, publication locks, audit records, and reconciliation paths. Durable operation resources remain a separate future slice because the current audit/status model does not provide an operation lifecycle.

## Scope

- Add `vnet create <name> --cidr <cidr>` with default-deny/WireGuard defaults, IPv4 and IPv6 CIDRs, safe duplicate rejection, audit, authority publication, and local helper reconciliation.
- Add `vnet subnet create <network>/<subnet> --cidr <cidr>` by loading current config and applying a revision-checked update without losing other desired fields.
- Add authenticated, revisioned `GET /v1/networks/{name}/subnets` and `/gateway` resources with typed SDK methods. Gateway reads expose desired configuration only.
- Update OpenAPI and stable-contract checks.

## Acceptance

- CLI creation accepts IPv4 and IPv6, rejects duplicates without changing revisions or overwriting state, and rejects invalid CIDR/name inputs.
- Subnet creation preserves policies, peering, DNS, gateway and existing subnets; overlap, host-bit, invalid-name, and stale-revision cases leave revisions unchanged.
- Successful CLI mutations create lifecycle audit entries, publish authority when configured, and request helper reconciliation through the existing flow.
- API reads require the existing read authorization, return the current config revision, return 404 for missing networks, and represent a missing gateway explicitly.
- SDK methods deserialize the same revisioned types; OpenAPI and contract checks describe the routes.
- Apache-2.0 remains the repository license.

## Exclusions

- Durable `/operations` resources and long-running operation IDs.
- Gateway mutation commands; existing gateway intent remains configurable through `vnet apply` and `vnet expose`.
- Changes to network dataplane behavior.

## Validation

Run focused CLI/API/SDK tests, workspace tests, formatting and Clippy. Keep the PR draft and push the completed slice after the current crash-recovery CI run has finished to avoid restarting that run.

## Implementation result

- [x] Implement both CLI creation commands with revision guards, audit, authority publication, and helper reconciliation.
- [x] Implement revisioned subnet and desired gateway API reads, SDK types/methods, OpenAPI schemas and route contracts.
- [x] CLI full test suite: 52 passed, 2 existing privileged ignores; six new focused authoring tests pass. CLI formatting and warnings-as-errors Clippy pass in Linux Docker.
- [x] API focused read test, SDK network contract tests (5 passed), Clippy, formatting, 10 API contract unit tests, OpenAPI route validator (28 paths / 34 operations), and `git diff --check` pass in Linux Docker.
- [x] The complete workspace suite, formatting, warnings-as-errors Clippy, Linux networking, Docker, libvirt, Debian package, and eight QEMU distro/family checks passed on exact PR head `22b32960614d7e4413b5579dec4f6e383d999f11` in [CI run 49886302774](https://github.com/k18labs/vNET/actions/runs/49886302774); CodeQL passed on the same commit. The implementation and docs are pushed to `feature/manual-overlay-reconcile`.

The combined API/SDK test command originally stalled while the linker compiled an unrelated SDK identity-contract binary on a Windows bind mount. Focused API and SDK tests were rerun with a container-local Cargo target directory and passed. Later exact-head workspace CI provides complete integration validation. The subsequent CLI `--if-match` implementation and its tests are documented in the README and implementation status.
