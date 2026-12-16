# Release-build benchmark run: Ubuntu 24.04 on WSL2

This run used release binaries on Ubuntu 24.04.5 LTS, WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`, an AMD Ryzen 7 7800X3D virtualized as 8 logical CPUs, iproute2 6.1.0, nftables 1.0.9, and iperf3 3.16. The host metadata marks the environment `virtualized`; these results do not establish native-host targets or physical two-host performance.

Run command:

```sh
cargo build --locked --release -p vnet-cli -p vnet-agent
bash benchmarks/run_all.sh --vnet-binary target/release/vnet --agent-binary target/release/vnet-agent
```

The default settings were used: one UDP flow, 30-second measurements, three iterations per path, 100 RTT probes, a 30-second idle warmup and 60-second idle sample, and 20 endpoint iterations. All six scenarios passed; the manifest and complete schema-versioned JSON measurements are in this directory.

| Scenario | WSL2 result |
| --- | --- |
| Idle agent | 6.10 MiB RSS; 0.00% of one logical core over 60 seconds |
| Local routing, IPv4 | vNET 445.2 Mbit/s; Linux veth baseline 1,256.4 Mbit/s; ratio 0.347; 0.95 target not met |
| Local routing, IPv6 | vNET 400.2 Mbit/s; Linux veth baseline 1,192.1 Mbit/s; ratio 0.344; 0.95 target not met |
| WireGuard overlay, IPv4 | 729.7 Mbit/s median; RTT p95 1.93 ms; no probe loss |
| WireGuard overlay, IPv6 | 742.7 Mbit/s median; RTT p95 0.252 ms; no probe loss |
| IPv4 gateway NAT | 520.5 Mbit/s median; RTT p95 0.034 ms |
| Default-deny filtering, IPv4 | 618.1 Mbit/s median; RTT p95 0.033 ms; no probe loss |
| Default-deny filtering, IPv6 | 434.0 Mbit/s median; RTT p95 0.039 ms; no probe loss |
| Endpoint creation | accepted-to-reconciled p95 171.50 ms; CLI end-to-end p95 215.67 ms |

The idle and endpoint observations are within their numerical targets in this virtualized run, but native dedicated-host acceptance remains open. Both routing ratios are well below the design target in WSL2. The harness report labels them as local observations only; do not use these results to claim native performance.
