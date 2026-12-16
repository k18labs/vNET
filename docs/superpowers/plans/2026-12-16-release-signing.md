# Release Signing Implementation Plan

**Design:** `docs/superpowers/specs/2026-12-16-release-signing-design.md`

## Task 1: Add and verify keyless signatures

**Files:** `.github/workflows/release.yml`

- Pin the Cosign installer action to immutable commit `881c63bd87e38389154debd8331404ce7ca8a3ab` and Cosign release `v3.1.5`.
- Sign the reproducible archive and checksum using `cosign sign-blob --yes --bundle`.
- Verify each bundle in the workflow with an exact repository/workflow/tag identity regex and `https://token.actions.githubusercontent.com` issuer.
- Upload bundles with the existing release workflow artifact; preserve current attestation behavior and scope `id-token: write` to this job.
- Check workflow YAML, diff, and release instructions. A live OIDC signing exercise requires a version tag workflow run and is verified by its generated job output.

## Task 2: Document verification and status

**Files:** `README.md`, `docs/IMPLEMENTATION_STATUS.md`

- Add consumer commands to verify the archive and checksum bundles, then verify SHA-256 and GitHub provenance.
- Clarify the certificate identity constraint and explain that manual publication remains unchanged.
- Record implementation and test scope without claiming a live tag run before one occurs.

## Completion

- [x] Validate workflow and documentation changes; inspect effective job permissions and identity constraints.
- [x] Commit and push the implementation; hosted pull request verification is in progress.
- [ ] Validate real signatures when the next version tag workflow runs.
