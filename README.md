# vNET

vNET is a self-hosted virtual networking platform for Linux, written in Rust. It is designed around isolated L3 networks, default-deny authorization, durable desired state, and encrypted WireGuard overlays.

> **Development status:** early implementation. The current workspace includes shared configuration validation, a SQLite desired-state store with transactional address allocation, a loopback-only management API, and `vnet`/`vnetd` entry points. Linux namespace setup, firewall enforcement, distributed enrollment, WireGuard reconciliation, DNS, and gateways are not implemented yet. Do not use this version to isolate production workloads.

## Workspace

- `vnet-core`: configuration types and validation.
- `vnet-controller`: SQLite desired state and IP address management.
- `vnet-api`: versioned HTTP API.
- `vnet-cli`: `vnet` command and `vnetd` local API daemon.

The API binds only to `127.0.0.1` by default and refuses non-loopback addresses. It does not yet provide remote authentication or TLS.

## Build

```sh
cargo build --workspace --release
cargo test --workspace
```

Linux development needs Rust, `iproute2`, `nftables`, and `wireguard-tools`. Network namespace and firewall operations require root or the relevant Linux capabilities. Windows can compile the control-plane workspace but cannot run the Linux dataplane.

## Quick start (control-plane preview)

```sh
cargo run -p vnet-cli --bin vnet -- validate examples/production.toml
cargo run -p vnet-cli --bin vnet -- apply examples/production.toml
cargo run -p vnet-cli --bin vnet -- status
cargo run -p vnet-cli --bin vnetd
```

`apply` currently persists desired configuration only; it does not create kernel networking objects. See [DESIGN.md](DESIGN.md) for the target architecture and release acceptance criteria.

## Security

Read [SECURITY.md](SECURITY.md) before running the daemon. Encryption does not replace workload authorization, and this early version does not yet enforce data-plane policy.

## License

Apache-2.0. See [LICENSE](LICENSE).
