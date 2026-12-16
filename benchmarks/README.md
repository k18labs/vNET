# vNET benchmarks

Run these benchmarks on a Linux host from a trusted checkout. They report idle agent cost, local routing against direct and router-based same-host Linux references, kernel WireGuard throughput, IPv4 NAT, default-deny filtering, and local endpoint readiness. Each scenario can run independently.

## Prerequisites

On Ubuntu 24.04, install the runtime tools and build the Linux binaries:

```sh
sudo apt-get install python3 iproute2 iputils-ping iperf3 nftables wireguard-tools procps
cargo build --locked --release -p vnet-cli -p vnet-agent
```

The scripts use Bash and Python 3.11 or later. Routing, overlay, gateway, and endpoint creation require root and a Linux environment that permits network namespace creation. Overlay needs kernel WireGuard support. Gateway needs nftables and conntrack, with IPv4 masquerade support for NAT. Idle sampling reads Linux `/proc` and can run without root. Use a dedicated Linux host for native performance measurements. A privileged Docker environment or WSL2 can validate the harness and produces virtualized results.

## Run the suite

```sh
sudo bash benchmarks/run_all.sh
sudo bash benchmarks/run_all.sh --output-dir target/benchmarks routing overlay gateway
```

Each invocation creates a new `run-*` directory under the requested output directory, which defaults to `target/benchmarks`. With no scenario names, the runner selects all six jobs. The choices are `idle-agent`, `routing`, `overlay`, `gateway-nat`, `gateway-filtering`, and `endpoint-creation`. The `gateway` shorthand selects both gateway jobs. Use `--family ipv4` or `--family ipv6` for a single address family in dual-stack scenarios. NAT and endpoint creation use IPv4. `--vnet-binary` and `--agent-binary` let you choose build artifacts.

For root runs, use an output directory and ancestor directories controlled by trusted accounts. Another account with write access to the output directory can rename a private run directory inside it.

For a short smoke with all scenarios and both address families:

```sh
sudo env VNET_BENCH_WARMUP_SECONDS=1 VNET_BENCH_RTT_PROBES=5 VNET_BENCH_ITERATIONS=1 \
  bash benchmarks/run_all.sh --traffic-seconds 1 --idle-warmup 1 --idle-seconds 2 \
  --endpoint-iterations 3
```

The runner logs each scenario's output and continues after an ordinary failure. It writes the run manifest and exits with status 1 if any scenario failed or did not produce a valid expected result. Results already emitted by a failed scenario stay in the run directory. The manifest links files whose schema, scenario name, and address family match the job's expected output.

On interruption, the runner asks the active script to stop and leaves the remaining scenarios unattempted. It writes the partial manifest when the script returns.

## Run individual scenarios

```sh
bash benchmarks/idle_agent.sh target/release/vnet-agent 30 60 target/benchmarks/idle-agent.json
sudo bash benchmarks/routing.sh target/release/vnet target/benchmarks both 30 1
sudo bash benchmarks/overlay.sh target/benchmarks both 30 1
sudo bash benchmarks/gateway.sh nat target/benchmarks ipv4 30 1
sudo bash benchmarks/gateway.sh filtering target/benchmarks both 30 1
sudo bash benchmarks/endpoint_creation.sh target/release/vnet 20 target/benchmarks/endpoint-creation.json
```

For traffic tests, the last two arguments are seconds and parallel UDP flows. The default offered rate is 10 Gbit/s, with a five-second warmup before each 30-second measured interval, three measured iterations per path, and 100 RTT probes. Set `VNET_BENCH_UDP_RATE` to a positive integer with an optional `K`, `M`, or `G` suffix (up to `1000G`) to change the per-flow UDP rate for routing, overlay, and gateway scenarios. `topology_result.py` also accepts `--offered-rate`. Lower offered rates can show behavior below saturation; they do not measure maximum throughput and must not be used alone to claim the 95% routing target. Set `VNET_BENCH_WARMUP_SECONDS`, `VNET_BENCH_ITERATIONS`, or `VNET_BENCH_RTT_PROBES` to override the default timings. Routing and gateway default to a 1,500-byte MTU and 1,400-byte UDP payload. Overlay defaults to a 1,420-byte inner MTU and 1,320-byte UDP payload over a 1,500-byte IPv4 underlay. `VNET_BENCH_MTU` and `VNET_BENCH_UDP_PAYLOAD_BYTES` override the values for an individual script.

An endpoint teardown failure reports the retained private database, a diagnostic log, and a retry command. Use that database to complete the removal. vNET intentionally retains the writer lock inode under `/run/vnet-writers` after a network is removed. Keep that lock in place.

## Results

Each scenario writes schema-version-1 JSON with `host`, `scenario`, `samples`, and `summary` fields. Host metadata includes kernel, distribution, CPU model/count, available tool versions, and virtualization indicators. `host.virtualization.status = "unknown"` means the collector found no known virtualization indicator. Confirm the host environment independently before making a native claim.

The run's `manifest.json` uses the same top-level fields. Its `samples` array contains one entry per attempted job with its name, status, exit code, log, errors, and validated result paths relative to the manifest directory. `scenario.selected` records the selected jobs and `summary` counts passed, failed, interrupted, and unattempted jobs.

| Result | What to read |
| --- | --- |
| `idle-agent.json` | RSS after the warmup and observed CPU time as a percentage of one logical core, while the agent polls an empty local database. |
| `routing-ipv4.json`, `routing-ipv6.json` | Four paths: `linux_direct` joins two namespaces with one veth; `linux_routed` routes through a third namespace and two veths without firewall policy; `linux_filtered` uses the same routed topology with ingress anti-spoof checks, default-deny forwarding, and counter-bearing new, established, reply, and related rules for the benchmark's UDP, TCP, and ICMP policies; and `vnet` runs the corresponding vNET policy plus its router plumbing. The proposed ratio compares vNET with `linux_filtered`; `vnet_to_linux_routed_baseline_throughput_ratio` separates policy and routing cost, and `linux_routed_to_direct_throughput_ratio` shows the added router-topology cost. Path order rotates each iteration. The filtered rules model vNET's forwarding policy for this traffic, but do not reproduce unrelated input-chain, DNS, endpoint, or gateway rules. Compare identical address-family, MTU, payload, flow, duration, warmup, and offered-rate settings. WSL and Docker results are virtualized diagnostics, not native-host performance acceptance. |
| `overlay-ipv4.json`, `overlay-ipv6.json` | Encrypted kernel WireGuard between two router namespaces on one host. The virtual underlay provides functional encrypted-path measurements. Physical cross-host behavior remains unmeasured. |
| `gateway-nat-ipv4.json` | Authorized IPv4 masquerade on the isolated gateway, with nftables rules recorded. |
| `gateway-filtering-ipv4.json`, `gateway-filtering-ipv6.json` | Authorized traffic through a default-deny gateway, with the rules and a verified one-way drop of the denied probe recorded. |
| `endpoint-creation.json` | `accepted_to_reconciled_ms` times the first endpoint write through exact-revision dataplane readiness. `cli_end_to_end_ms` includes process startup and shutdown. Older binaries mark the internal timing unavailable. |

Traffic results report received throughput, delivered and offered packet rates where available, and RTT samples or summaries with loss. CPU fields come from the iperf3 processes. Read the scenario's policy or encryption fields when interpreting the results. The suite provides diagnostics without enforcing a CI performance threshold. See the [design targets](../DESIGN.md#14-performance-targets) and [measured virtualized evidence](../docs/IMPLEMENTATION_STATUS.md).
