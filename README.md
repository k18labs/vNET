# vNET

vNET is a self-hosted virtual networking platform for Linux, written in Rust. It is designed around isolated L3 networks, default-deny authorization, durable desired state, and encrypted WireGuard overlays.

> **Development status:** early implementation. The v0.1 local dataplane is functional for Linux: each network has a private router namespace, endpoints have isolated namespaces and routed veth links, and `nftables` enforces default-deny plus configured TCP/UDP/ICMP policies. Private UDP and TCP DNS for A/AAAA records works inside local workload namespaces. Privileged CI verifies encrypted overlay traffic; independent-kernel QEMU acceptance covers peering, bilateral policy, and revocation. Physical two-host acceptance remains incomplete. The admin API supports node enrollment and key management. Optional mTLS protects remote administration and supports scoped agent pull/status; Linux agents can apply controller-assigned policy and WireGuard peers behind a bounded dual-stack lease gate. Explicit IPv4 outbound NAT, routed IPv6 egress, and TCP/UDP ingress exposure are available only through an operator-provisioned, attested uplink. Ingress is scoped to the explicitly named gateway node and endpoints assigned to that node; it does not add source NAT or terminate TLS. A packaged systemd sleep guard closes remote lease gates before system sleep and requires a fresh grant after resume; systemd QEMU acceptance covers IPv4 and IPv6. Direct suspend paths that bypass `sleep.target` remain unsupported, and physical two-host acceptance, broader compatibility coverage, and independent security review remain incomplete. Do not use this version to isolate production workloads.

See the [two-host overlay acceptance procedure](docs/two-host-acceptance.md) for the physical underlay evidence still required.

## Workspace

- `vnet-core`: configuration types and validation.
- `vnet-controller`: SQLite desired state and IP address management.
- `vnet-agent`: periodic dataplane reconciliation with persisted status and retry handling.
- `vnet-dataplane`: Linux network namespace, routing, anti-spoofing, and nftables policy backend.
- `vnet-overlay`: WireGuard key, peer-prefix, and tunnel-state reconciliation primitives.
- `vnet-dns`: network-scoped authoritative DNS registry and UDP/TCP server adapter.
- `vnet-identity`: one-time node enrollment, key rotation, and revocation primitives.
- `vnet-api`: versioned HTTP API.
- `vnet-sdk`: asynchronous typed Rust client for the management API.
- `vnet-cli`: `vnet` command and `vnetd` local API daemon.

The API binds only to `127.0.0.1` by default and refuses non-loopback addresses unless mutual TLS is configured. It requires a bearer token from a protected file and caps request bodies. See [API.md](docs/API.md).

## Build

```sh
cargo build --workspace --release
cargo test --workspace
```

Development requires Rust 1.89 or newer and a C toolchain (`build-essential` on Debian/Ubuntu); Debian package and release archive builds also need `cargo-about` 0.9.3 (`cargo install --locked --features cli cargo-about --version 0.9.3`) and Debian package builds need `dpkg-dev`. Linux runtime operations need `iproute2`, `nftables`, `wireguard-tools`, and `conntrack`. Network namespace and firewall operations require root or the relevant Linux capabilities. On Windows, use Docker or WSL to build and test the Linux dataplane; Windows cannot run it natively.

## Performance benchmarks

Run `sudo bash benchmarks/run_all.sh` on Linux after building `vnet` and `vnet-agent` and installing the benchmark tools. The suite collects separate JSON results for idle agent use, local routing, WireGuard, IPv4 NAT, filtering, and endpoint readiness. See the [benchmark guide](benchmarks/README.md) for prerequisites, scenario selection, and how to interpret results from WSL2 and Docker.

## Quick start (control-plane preview)

```sh
cargo run -p vnet-cli --bin vnet -- validate examples/production.toml
cargo run -p vnet-cli --bin vnet -- apply examples/production.toml
cargo run -p vnet-cli --bin vnet -- status
cargo run -p vnet-cli --bin vnet -- nodes list
cargo run -p vnet-cli --bin vnet -- peer approve production analytics
cargo run -p vnet-cli --bin vnet -- peer list production
cargo run -p vnet-cli --bin vnet -- stats
cargo run -p vnet-cli --bin vnet -- stats --live
cargo run -p vnet-cli --bin vnet -- stats --live --format prometheus
cargo run -p vnet-cli --bin vnet -- doctor
install -d -m 700 "$HOME/.config/vnet"
openssl rand -hex 32 > "$HOME/.config/vnet/api.token"
chmod 600 "$HOME/.config/vnet/api.token"
cargo run -p vnet-cli --bin vnetd -- --api-token-file "$HOME/.config/vnet/api.token"
```

Local `apply` validates and persists configuration, then asks the root-owned helper to reconcile Linux namespaces and the firewall. Local `apply`, network deletion, endpoint creation/deletion, exposure changes, configured local overlay reconciliation, and local `vnet run` can run as the configured allowlisted operator account; see [local helper setup](docs/API.md#local-privileged-helper). The helper requires a pre-provisioned operator-owned database. Local `vnet run` streams workload I/O through the helper and preserves the workload exit status. If the helper is unavailable, only a root CLI may use the direct-launch fallback; non-root callers fail. Other connection, authentication, or helper errors do not trigger fallback. Remote-authority operations publish desired state and are reconciled by the assigned agent. `peer approve <network> <peer>` records one side's peering approval; the other network must approve separately, and overlapping subnet prefixes are rejected. Approved peering installs direct subnet routes. Traffic requires a matching directional peering policy on both networks; either side's deny blocks the flow. Peering is nontransitive. Same-kernel two-agent acceptance covers route installation, policy changes, and route withdrawal; physical multi-host acceptance remains outstanding. IPv4 reserves its first usable subnet address; IPv6 reserves the subnet-router anycast address. Explicit IPv4 outbound NAT and routed IPv6 egress require a pre-provisioned uplink inside the private router namespace; vNET verifies its alias, link type, family-specific address, and default route before enabling forwarding. Ingress exposure uses an explicit TCP or UDP address and port and requires the endpoint to be assigned to the gateway node. `expose add`, `expose list`, and `expose remove` manage those revisioned rules. Ingress forwarding preserves the client source address and does not terminate TLS. Local DNS supports UDP/TCP A/AAAA records; opt-in suffix forwarding sends matching names only to configured upstreams, while unmatched external names remain refused. Each forwarding suffix can also opt into local DNSSEC chain validation; see [DNS forwarding configuration](docs/API.md#dns-forwarding) for limits and current acceptance coverage. `stats` reports stored network, endpoint, and reconciliation counts; `stats --live` also reads local nftables policy counters since the last reconciliation and requires local dataplane privileges. Add `--format prometheus` to emit stored gauges and live policy packet/byte counters in Prometheus text format. See [DESIGN.md](DESIGN.md) for the target architecture and release acceptance criteria.

Use `vnet validate network.toml` to check configuration, or `vnet apply --dry-run network.toml` to validate it and print a JSON summary without changing state. A normal `apply` persists the desired state and reconciles the local Linux dataplane.

Use `vnet apply network.toml --if-match REVISION` to reject an update when the network's current revision differs from the supplied positive revision. Omitting the option preserves ordinary apply behavior. Combining `--dry-run --if-match REVISION` checks an existing database without saving desired configuration, advancing revisions, recording audit events, or running schema migrations; a successful check does not reserve that revision for a later apply.

Identity operations use a separate identity database. The management API binds to loopback by default. Remote access requires the configured mutual TLS and bearer-token controls.

### Backing up and restoring state

Back up both SQLite databases with `vnet --db /var/lib/vnet/controller.db --identity-db /var/lib/vnet/identity.db state backup --output /secure/backups/vnet-2026-12-10`. The destination must be a new directory. On Unix, vNET creates it with mode `0700` and stores database and manifest files with mode `0600`. The versioned `manifest.json` records the pinned controller identity and SHA-256 checksums. The backup uses SQLite's online backup API while holding the shared authority publication lock, so do not move or remove lock files during the operation.

For a recovery drill, verify the manifest checksums, then copy both database files into a restricted isolated directory and run `vnet --db /restore-test/controller.sqlite --identity-db /restore-test/identity.sqlite status` and the appropriate read-only `vnet nodes list`, `vnet routes list`, and `vnet audit` commands. Keep the restored environment disconnected from forwarding until you have reviewed the controller identity and authority state and completed the documented recovery procedure. Opening a restored controller database does not reactivate its authority; changing its pinned identity requires explicit authority recovery. Never copy live `-wal` or `-shm` files as a backup. The backup command does not install snapshots into production.

For DNS to stay available to endpoints created with `vnet endpoint create`, keep `vnet-agent` running. Its DNS service lifetime matches the agent process. A `vnet run` workload gets DNS for the lifetime of that command. The agent uses the same desired-state database as `vnetd` and needs Linux networking privileges.

```sh
sudo cargo run -p vnet-agent -- --db "$HOME/.local/share/vnet/vnet.db"
```

## Manual WireGuard overlay

On each Linux host, apply the network to create its private router namespace. In each host's identity database, enroll the local node and its peers under the same network name used by `vnet apply`. When using `vnet-helper`, set its identity database to the same database used by identity administration, and create a root-owned overlay profile at `/etc/vnet/overlays.toml` from [`deploy/overlays.toml.example`](deploy/overlays.toml.example). Configure each host's local identity, root-owned mode `0600` private key file, local tunnel addresses, and listen port in that profile. The identity database must be operator-owned mode `0600` in the helper's trusted operator data directory.

Keep all memberships managed on a host in its authoritative identity database. Enroll a distinct WireGuard key for each node and network membership. Give each router on a host a separate UDP listen port. Record the reachable endpoint for each membership. The authenticated endpoint and key-rotation APIs accept a `network` field. Specify the network whenever a node has multiple memberships.

```sh
sudo vnet --db /var/lib/vnet/vnet.db identity endpoint --network blue node-b 192.0.2.20:51821
sudo vnet --db /var/lib/vnet/vnet.db overlay reconcile --network blue
```

The helper loads all local overlay settings from the root-owned profile. The CLI sends only the network name to the helper, which checks the current membership and key before reconciling. Assign tunnel addresses whose host IPs and connected subnets are clear of workload routes. Give peers their authorized workload prefixes and configure permitted flows on both routers. Different tunnel hosts can share a dedicated connected WireGuard subnet.

The WireGuard interface MTU defaults to 1420 bytes and can be set in the root-owned overlay profile (1280–9000). On Linux, reconciliation also checks the current route MTU to each peer endpoint in the UDP socket namespace and lowers the tunnel MTU to fit a smaller discovered path MTU. The kernel learns path MTUs from ICMP Packet Too Big messages; reconcile after an underlay path change. IPv6 Packet Too Big messages must be delivered.

vNET creates the WireGuard interface and UDP socket in the root network namespace, then moves the interface into the tenant router. Each manual overlay uses a single dedicated interface, initially `vnet-wg0`. Reconciliation verifies its root-owned creation receipt, namespace, sysfs object, and interface alias before using it. An existing tunnel without a matching receipt requires operator inspection.

**Upgrading existing deployments.** Quiesce legacy tunnels on every host before upgrading. Verify their ownership and remove the old interfaces before enabling the new reconciler. Identity schema version 3 preserves keys and endpoints belonging to a single membership. It quarantines keys that were shared across networks and clears their endpoints. Use scoped key rotation with the prior key and a distinct new key per membership, then set each endpoint. Retired keys stay bound to their original membership. Node revocation applies to all of its memberships.

**Route ownership.** Reconciliation checks peer prefixes and local addresses for overlaps and rechecks route and address additions immediately before installation. An ordinary unicast default allows more-specific destinations. A terminal default protects the whole address family. New direct routes use protocol 242 and metric 4242. Cleanup requires an inspected managed route and an unambiguous family-specific delete. A matching IPv6 multipath group with undisclosed sibling protocols remains protected. A legacy IPv4 boot route with zero or omitted metric may match competing metrics.

**Writer coordination.** Use one coordinated writer for each tenant's routing tables and interfaces. Local vNET writers hold an exclusive lock at `/run/vnet-writers/<router-namespace>`. Integrations that modify the same state must hold that lock for their full operation. Keep the lock files in place. Linux route inspection and the following add or delete use separate netlink operations. An independent writer can change an overlapping prefix in that interval, including during an exclusive exact-prefix add.

For locally managed routers, rerun reconciliation on each participating host after a membership, endpoint, or key change. Remotely managed routers receive assigned membership and endpoint changes through the authenticated controller agent channel. It withdraws revoked peers before reporting unrelated route conflicts and removes an owned tunnel when its local membership is revoked. See [API.md](docs/API.md) for remote agent setup requirements and [implementation status](docs/IMPLEMENTATION_STATUS.md) for the remaining acceptance gaps.

See [implementation status](docs/IMPLEMENTATION_STATUS.md) for roadmap coverage and current verification evidence.

Linux systemd deployment templates and setup guidance are in [deploy](deploy/README.md). An experimental Debian package can be built locally for `amd64` and `arm64` with [packaging/deb](packaging/deb/README.md); CI currently emits an `amd64` package only. Signed distribution repositories, broader distribution coverage, and production hardening remain future work.

### Release artifacts

Pushing a `vMAJOR.MINOR.PATCH` tag runs the pinned Ubuntu 24.04 release build. It builds the Linux `x86_64` archive twice in separate Cargo target directories, requires byte-for-byte identical archives, and publishes the archive, SHA-256 file, and Cosign Sigstore bundles as workflow artifacts. GitHub also generates a build provenance attestation for the archive. Releases are not published automatically.

Install Cosign, then verify the archive and checksum signatures before using them. The certificate identity is restricted to this repository's release workflow on a version tag, and the issuer is GitHub Actions OIDC:

```sh
cosign verify-blob --bundle vnet-VERSION-linux-x86_64.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/k18labs/vNET/\.github/workflows/release\.yml@refs/tags/v[^/]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vnet-VERSION-linux-x86_64.tar.gz
cosign verify-blob --bundle vnet-VERSION-linux-x86_64.tar.gz.sha256.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/k18labs/vNET/\.github/workflows/release\.yml@refs/tags/v[^/]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vnet-VERSION-linux-x86_64.tar.gz.sha256
sha256sum -c vnet-VERSION-linux-x86_64.tar.gz.sha256
gh attestation verify vnet-VERSION-linux-x86_64.tar.gz -R k18labs/vNET
```

Reproducibility is currently checked only for this Linux `x86_64` artifact on the pinned runner image. The tag workflow signs and verifies bundles; validate a real tag run before relying on the published signatures.

## Security

Read [SECURITY.md](SECURITY.md) before running the daemon. Encryption does not replace workload authorization. See [implementation status](docs/IMPLEMENTATION_STATUS.md) for limits and verification evidence.

## License

Apache-2.0. See [LICENSE](LICENSE).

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

