# Release benchmark run: Arch Linux on WSL2

This run used release binaries built at vNET commit `31dc2e45098b70823fa86fa95eb861cb2f36368b` with Rust 1.89.0. The host was Arch Linux on WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, with an AMD Ryzen 7 7800X3D virtualized as 8 logical CPUs, iproute2 7.3.0, nftables 1.1.7, and iperf3 3.22.1. Host metadata marks this environment virtualized; these results do not establish native-host performance or physical multi-host acceptance.

The run used one UDP flow, 30-second traffic measurements, three iterations per path, 100 RTT probes, a 30-second idle warmup and 60-second idle sample, and 20 endpoint iterations. All six scenarios passed. The complete schema-versioned JSON data, logs, and manifest are stored alongside this file.

| Scenario | WSL2 result |
| --- | --- |
| Idle agent | 7.35 MiB RSS; 0.0167% of one logical core over 60 seconds |
| Local routing, IPv4 | vNET 758.9 Mbit/s; filtered Linux router baseline 745.4 Mbit/s (1.018 ratio); vNET/routed Linux ratio 0.649 |
| Local routing, IPv6 | vNET 656.6 Mbit/s; filtered Linux router baseline 634.8 Mbit/s (1.028 ratio); vNET/routed Linux ratio 0.647 |
| WireGuard overlay, IPv4 | 726.6 Mbit/s median; RTT p95 0.820 ms; no probe loss |
| WireGuard overlay, IPv6 | 830.6 Mbit/s median; RTT p95 0.788 ms; no probe loss |
| IPv4 gateway NAT | 627.4 Mbit/s median; RTT p95 0.026 ms; no probe loss |
| Default-deny filtering, IPv4 | 837.7 Mbit/s median; RTT p95 0.025 ms; no probe loss |
| Default-deny filtering, IPv6 | 711.1 Mbit/s median; RTT p95 0.028 ms; no probe loss |
| Endpoint creation | accepted-to-reconciled p95 170.17 ms; CLI end-to-end p95 214.11 ms |

The proposed routing ratio against the filtered Linux reference was above 0.95 for both address families in this WSL2 run. The vNET-to-routed-Linux ratio is about 0.65; that comparison includes the additional routing topology and should not be read as an equivalent-policy overhead measurement. These are virtualized observations only. Dedicated native-host performance and physical two-host WireGuard acceptance remain open.
