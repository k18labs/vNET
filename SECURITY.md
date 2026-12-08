# Security policy

## Current limits

This project is under active development and has not been independently audited. The current API is loopback-only, but it does not authenticate callers on the local machine. The current controller persists desired state and does not enforce it in the Linux kernel. Do not rely on vNET for workload isolation or production security yet.

The controller database may contain network configuration and endpoint addresses. Protect its directory with normal host permissions. Do not put private keys or credentials in TOML configuration.

## Reporting a vulnerability

Please do not include exploit details in public issues. Use GitHub's private vulnerability reporting for this repository when available. Include affected commit/version, impact, and reproduction details. Reports are reviewed by maintainers before public disclosure.

## Security goals

vNET aims for default-deny policy, authenticated node membership, source-address validation, narrow privileged operations, bounded management requests, encrypted cross-host transport, and no implicit public ingress or egress. These goals are not claims about the current implementation. An independent security review is required before production claims.
