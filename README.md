# vNET

vNET is a self-hosted virtual networking platform for Linux, written in Rust. It is designed around isolated L3 networks, default-deny authorization, durable desired state, and encrypted WireGuard overlays.

> **Development status:** early implementation. The v0.1 local dataplane is functional for Linux: each network has a private router namespace, endpoints have isolated namespaces and routed veth links, and `nftables` enforces default-deny plus configured TCP/UDP/ICMP policies. Private UDP and TCP DNS for A/AAAA records works inside local workload namespaces. A local admin API supports one-time node enrollment and key management; optional mutual TLS can protect remote API access. Remote node enrollment and WireGuard peer propagation, gateways, and independent security review remain incomplete. Do not use this version to isolate production workloads.

## Workspace

- `vnet-core`: configuration types and validation.
- `vnet-controller`: SQLite desired state and IP address management.
- `vnet-agent`: periodic dataplane reconciliation with persisted status and retry handling.
- `vnet-dataplane`: Linux network namespace, routing, anti-spoofing, and nftables policy backend.
- `vnet-overlay`: WireGuard key, peer-prefix, and tunnel-state reconciliation primitives.
- `vnet-dns`: network-scoped authoritative DNS registry and UDP/TCP server adapter.
- `vnet-identity`: one-time node enrollment, key rotation, and revocation primitives.
- `vnet-api`: versioned HTTP API.
- `vnet-cli`: `vnet` command and `vnetd` local API daemon.

The API binds only to `127.0.0.1` by default and refuses non-loopback addresses unless mutual TLS is configured. It requires a bearer token from a protected file and caps request bodies. See [API.md](docs/API.md).

## Build

```sh
cargo build --workspace --release
cargo test --workspace
```

Development requires Rust 1.88 or newer. Linux also needs `iproute2`, `nftables`, and `wireguard-tools`. Network namespace and firewall operations require root or the relevant Linux capabilities. Windows can compile the control-plane workspace but cannot run the Linux dataplane.

## Quick start (control-plane preview)

```sh
cargo run -p vnet-cli --bin vnet -- validate examples/production.toml
cargo run -p vnet-cli --bin vnet -- apply examples/production.toml
cargo run -p vnet-cli --bin vnet -- status
cargo run -p vnet-cli --bin vnet -- stats
cargo run -p vnet-cli --bin vnet -- doctor
install -d -m 700 "$HOME/.config/vnet"
openssl rand -hex 32 > "$HOME/.config/vnet/api.token"
chmod 600 "$HOME/.config/vnet/api.token"
cargo run -p vnet-cli --bin vnetd -- --api-token-file "$HOME/.config/vnet/api.token"
```

`apply` validates and persists configuration, then reconciles local Linux namespaces and the firewall. It requires root or equivalent `CAP_NET_ADMIN` access. IPv4 reserves its first usable subnet address; IPv6 reserves the subnet-router anycast address. Cross-host peer propagation and gateway configuration remain inactive; local DNS supports UDP/TCP A/AAAA records without forwarding. `stats` reports stored network, endpoint, and reconciliation counts; it does not collect live traffic metrics. See [DESIGN.md](DESIGN.md) for the target architecture and release acceptance criteria.

Use `vnet validate network.toml` to check configuration, or `vnet apply --dry-run network.toml` to validate it and print a JSON summary without changing state. A normal `apply` persists the desired state and reconciles the local Linux dataplane.

Identity operations use a separate identity database. The management API binds to loopback by default; remote access requires the configured mutual TLS and bearer-token controls. Identity changes are not yet propagated to agents or WireGuard peers, and the overlay crate is not connected to the controller for cross-host routing. For DNS to stay available to endpoints created with `vnet endpoint create`, keep `vnet-agent` running; its DNS service lifetime matches the agent process. A `vnet run` workload gets DNS for the lifetime of that command. The agent uses the same desired-state database as `vnetd` and needs Linux networking privileges:

After enrolling a node, record its reachable WireGuard UDP address with `vnet identity endpoint <node-id> <host:port>` or the authenticated `PUT /v1/identity/nodes/{identity}/endpoint` API route. This supplies peer configuration metadata; cross-host peer reconciliation is still in progress.

```sh
sudo cargo run -p vnet-agent -- --db "$HOME/.local/share/vnet/vnet.db"
```

## Optional Memguard allocator

The `memguard` feature on `vnet-cli` and `vnet-agent` opts those processes into
Memguard's balanced global allocator. It is disabled by default. Build the
Memguard native shared library first, as described in the [Memguard Rust
binding guide](https://github.com/k18labs/memguard/tree/main/bindings/rust).
Point Rust at the directory containing `libmemguard.so` and the runtime loader
at the directory containing that shared object, then build the products with:

```sh
export RUSTFLAGS="-L native=/path/to/memguard/lib"
export LD_LIBRARY_PATH="/path/to/memguard/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cargo build --release -p vnet-cli --features vnet-cli/memguard
cargo build --release -p vnet-agent --features vnet-agent/memguard
```

This integration initializes Memguard at process startup and keeps it active
until process exit. The `vnet`, `vnetd`, and `vnet-agent` binaries are covered.
Measure the actual vNET workload before choosing this feature for deployment;
the allocator can change throughput and memory use. This does not add network
isolation or process sandboxing. The Memguard feature does not target macOS.

See [implementation status](docs/IMPLEMENTATION_STATUS.md) for roadmap coverage and current verification evidence.

## Security

Read [SECURITY.md](SECURITY.md) before running the daemon. Encryption does not replace workload authorization. See [implementation status](docs/IMPLEMENTATION_STATUS.md) for limits and verification evidence.

## License

Apache-2.0. See [LICENSE](LICENSE).
