# Security policy

This repository follows the [K18Labs organization security policy](https://github.com/k18labs/.github/blob/main/SECURITY.md). The project-specific notes below supplement that shared reporting and disclosure policy.

## Current limits

This project is under active development and has not been independently audited. The current API is loopback-only, but it does not authenticate callers on the local machine; do not expose or tunnel it. The local CLI backend writes directly to Linux networking through validated `ip` and `nft` arguments. It is not yet a narrow privileged helper, and a compromised host administrator can change every local network namespace. Do not rely on vNET for production security yet.

The controller database may contain network configuration and endpoint addresses. Protect its directory with normal host permissions. Do not put private keys or credentials in TOML configuration.

## Reporting a vulnerability

Please do not include exploit details in public issues. Use GitHub's private vulnerability reporting for this repository when available. Include affected commit/version, impact, and reproduction details. Reports are reviewed by maintainers before public disclosure.

## Security goals

vNET aims for default-deny policy, authenticated node membership, source-address validation, narrow privileged operations, bounded management requests, encrypted cross-host transport, and no implicit public ingress or egress. These goals are not claims about the current implementation. An independent security review is required before production claims.
