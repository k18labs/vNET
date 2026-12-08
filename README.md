# vNET

vNET is a self-hosted virtual networking platform for Linux, written in Rust. It is designed around isolated L3 networks, default-deny authorization, durable desired state, and encrypted WireGuard overlays.

> **Development status:** early implementation. The v0.1 local dataplane is functional for Linux: each network has a private router namespace, endpoints have isolated namespaces and routed veth links, and `nftables` enforces default-deny plus configured TCP/UDP/ICMP policies. Private UDP DNS for A/AAAA records works inside local workload namespaces. A local admin API supports one-time node enrollment and key management, but remote enrollment, WireGuard peer propagation, DNS TCP/forwarding, gateways, remote management access, and independent security review are still incomplete. Do not use this version to isolate production workloads.

## Workspace

- `vnet-core`: configuration types and validation.
- `vnet-controller`: SQLite desired state and IP address management.
- `vnet-agent`: periodic dataplane reconciliation with persisted status and retry handling.
- `vnet-dataplane`: Linux network namespace, routing, anti-spoofing, and nftables policy backend.
- `vnet-overlay`: WireGuard key, peer-prefix, and tunnel-state reconciliation primitives.
- `vnet-dns`: network-scoped authoritative DNS registry and UDP server adapter.
- `vnet-identity`: one-time node enrollment, key rotation, and revocation primitives.
- `vnet-api`: versioned HTTP API.
- `vnet-cli`: `vnet` command and `vnetd` local API daemon.

The API binds only to `127.0.0.1` by default and refuses non-loopback addresses. It requires a bearer token from a protected file and caps request bodies; remote TLS and remote access are not supported. See [API.md](docs/API.md).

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
cargo run -p vnet-cli --bin vnet -- doctor
install -d -m 700 "$HOME/.config/vnet"
openssl rand -hex 32 > "$HOME/.config/vnet/api.token"
chmod 600 "$HOME/.config/vnet/api.token"
cargo run -p vnet-cli --bin vnetd -- --api-token-file "$HOME/.config/vnet/api.token"
```

`apply` validates and persists configuration, then reconciles local Linux namespaces and the firewall. It requires root or equivalent `CAP_NET_ADMIN` access. IPv4 reserves its first usable subnet address; IPv6 reserves the subnet-router anycast address. Cross-host encryption and gateway configuration remain inactive; local DNS supports UDP A/AAAA records without forwarding. See [DESIGN.md](DESIGN.md) for the target architecture and release acceptance criteria.

The identity API is available only through the loopback management API and stores records separately; identity changes are not yet propagated to agents or WireGuard peers. The overlay crate is not connected to the controller for cross-host routing. For DNS to stay available to endpoints created with `vnet endpoint create`, keep `vnet-agent` running; its DNS service lifetime matches the agent process. A `vnet run` workload gets DNS for the lifetime of that command. The agent uses the same desired-state database as `vnetd` and needs Linux networking privileges:

```sh
sudo cargo run -p vnet-agent -- --db "$HOME/.local/share/vnet/vnet.db"
```

See [implementation status](docs/IMPLEMENTATION_STATUS.md) for roadmap coverage and current verification evidence.

## Security

Read [SECURITY.md](SECURITY.md) before running the daemon. Encryption does not replace workload authorization. See [implementation status](docs/IMPLEMENTATION_STATUS.md) for limits and verification evidence.

## License

Apache-2.0. See [LICENSE](LICENSE).
