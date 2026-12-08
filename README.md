# vNET

vNET is a self-hosted virtual networking platform for Linux, written in Rust. It is designed around isolated L3 networks, default-deny authorization, durable desired state, and encrypted WireGuard overlays.

> **Development status:** early implementation. The v0.1 local dataplane is functional for Linux: each network has a private router namespace, endpoints have isolated namespaces and routed veth links, and `nftables` enforces default-deny plus configured TCP/UDP/ICMP policies. Private UDP and TCP DNS for A/AAAA records works inside local workload namespaces. A local admin API supports one-time node enrollment and key management; optional mutual TLS can protect remote API access. Operators can reconcile WireGuard peers manually on Linux. Remote node enrollment, automatic peer propagation, gateways, and independent security review remain incomplete. Do not use this version to isolate production workloads.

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

Identity operations use a separate identity database. The management API binds to loopback by default. Remote access requires the configured mutual TLS and bearer-token controls.

For DNS to stay available to endpoints created with `vnet endpoint create`, keep `vnet-agent` running. Its DNS service lifetime matches the agent process. A `vnet run` workload gets DNS for the lifetime of that command. The agent uses the same desired-state database as `vnetd` and needs Linux networking privileges.

```sh
sudo cargo run -p vnet-agent -- --db "$HOME/.local/share/vnet/vnet.db"
```

## Manual WireGuard overlay

On each Linux host, apply the network to create its private router namespace. In each host's identity database, enroll the local node and its peers under the same network name used by `vnet apply`. The CLI derives the identity database from `--db`. For example, `/var/lib/vnet/vnet.db` uses `/var/lib/vnet/vnet.identity.db`.

Record each peer's reachable underlay UDP endpoint with `vnet identity endpoint <node-id> <host:port>` or the authenticated `PUT /v1/identity/nodes/{identity}/endpoint` API route. For example, on `node-a` in network `blue`, record `node-b`'s endpoint and apply the overlay with networking privileges.

```sh
sudo vnet --db /var/lib/vnet/vnet.db identity endpoint node-b 192.0.2.20:51820
sudo vnet --db /var/lib/vnet/vnet.db overlay reconcile \
  --network blue --identity node-a --private-key-file /etc/vnet/node-a.key \
  --address 10.254.0.1/32 --listen-port 51820
```

Use a regular private-key file with mode `0600` or stricter. The key must match the local node's enrolled WireGuard public key. Supply one or more local tunnel addresses with `--address` and a nonzero UDP listen port. Authorized peer prefixes control which addresses WireGuard routes to and accepts from each peer. The WireGuard interface and routes live in the private router namespace, while the UDP socket stays in the root network namespace.

The interface defaults to `vnet-wg0`. Use `--interface` to choose a dedicated name, and use the same name on subsequent runs. If reconciliation reports that the name exists in the root namespace, choose another dedicated name or remove the existing interface only after verifying that an interrupted run created it.

Workload traffic follows the subnet policies installed by `vnet apply`. Give each peer the prefixes for its remote workloads and define the permitted flows on both routers. Before changing the interface, reconciliation checks whether any peer prefix contains a configured local tunnel IP or overlaps a protected route in the target namespace and table. Two tunnel hosts can share a connected WireGuard subnet. An ordinary unicast default permits more-specific peer routes. A blackhole or prohibit default protects the entire address family.

New direct routes on the dedicated WireGuard interface use routing protocol 242 and metric 4242. Cleanup uses the inspected route attributes, including the device, table, protocol and metric. Older protocol-242 routes with another metric are preserved. Reconciliation stops before changing the network if a deletion could also match another route, including a gateway route. For a legacy IPv4 boot-protocol route with zero or no displayed metric, even a competing route with a different metric can make deletion ambiguous. The final inspection and deletion are separate Linux operations. Coordinate external route changes with reconciliation to avoid a race between them.

Run the command on each participating host and rerun it to apply endpoint, key, or membership changes. The command reads the current active authorization and removes peers whose enrollment has been revoked. Automatic controller-to-agent propagation remains unimplemented.

See [implementation status](docs/IMPLEMENTATION_STATUS.md) for roadmap coverage and current verification evidence.

## Security

Read [SECURITY.md](SECURITY.md) before running the daemon. Encryption does not replace workload authorization. See [implementation status](docs/IMPLEMENTATION_STATUS.md) for limits and verification evidence.

## License

Apache-2.0. See [LICENSE](LICENSE).
