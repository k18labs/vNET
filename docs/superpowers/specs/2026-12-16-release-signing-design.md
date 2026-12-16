# Keyless Release Artifact Signatures

**Status:** Approved for implementation under the vNET build and release goal

**Date:** 2026-12-16

## Intent

Provide consumers a conventional, independently verifiable signature for the reproducible Linux release archive and its SHA-256 checksum, in addition to the existing GitHub build provenance attestation.

## Design

- Keep release creation manual. A `v*` tag continues to build and upload workflow artifacts; this change does not publish a GitHub Release.
- After reproducibility succeeds, use Sigstore Cosign keyless blob signing in the existing release job. Use GitHub Actions OIDC and the public Sigstore services; store no long-lived private signing key.
- Grant `id-token: write` only to the release job. Pin the Cosign installer action to an immutable commit and pin the Cosign version.
- Sign both the archive and its `.sha256` checksum file. Emit one Sigstore bundle for each. Verify both bundles in the workflow using the expected GitHub OIDC issuer and a certificate identity regex restricted to `k18labs/vNET`, `.github/workflows/release.yml`, and `refs/tags/v*`.
- Upload the bundles as artifacts with the archive, checksum, and existing provenance attestation. Do not replace or weaken reproducibility or provenance verification.
- Document local verification of the signature bundles and keep SHA-256 and GitHub attestation verification instructions.

## Acceptance

- Workflow YAML validates and preserves least-privilege permissions.
- A tag workflow signs and verifies the archive and checksum before upload.
- Consumer instructions constrain issuer and workflow identity and identify all required files.
- No release is published automatically, and no signing secret is introduced.
