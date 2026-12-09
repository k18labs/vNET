# Security policy

This repository follows the [K18Labs organization security policy](https://github.com/k18labs/.github/blob/main/SECURITY.md). The project-specific notes below supplement that shared reporting and disclosure policy.

## Current limits

The management API requires a bearer token, and the remote agent routes require mutual TLS. A root-owned helper handles local apply, network and endpoint lifecycle, and exposure changes for allowlisted operators. Workload launch and overlay reconciliation still require root or equivalent Linux capabilities and can write directly to Linux networking through validated `ip` and `nft` arguments. Raw SQLite writers that bypass coordinated API/CLI paths are outside the publication lock. Authenticated authorized API mutations are recorded in a bounded SQLite audit trail; CLI changes, unauthorized requests, and packet-level policy decisions are not included. A compromised host administrator can change every local network namespace. vNET is under active development and has not been independently audited; do not rely on it for production security yet.

The controller database may contain network configuration and endpoint addresses. Protect its directory with normal host permissions. Do not put private keys or credentials in TOML configuration.

## Reporting a vulnerability

Please do not include exploit details in public issues. Use GitHub's private vulnerability reporting for this repository when available. Include affected commit/version, impact, and reproduction details. Reports are reviewed by maintainers before public disclosure.

## Security goals

vNET aims for default-deny policy, authenticated node membership, source-address validation, narrow privileged operations, bounded management requests, encrypted cross-host transport, and no implicit public ingress or egress. These goals are not claims about the current implementation. An independent security review is required before production claims.
