# Release benchmark run: Arch Linux on WSL2

This run used release binaries built from vNET commit `cb7422020cbe0eae9d65706da9b27c384fda429b` with Rust 1.89.0. The host was Arch Linux on WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, with an AMD Ryzen 7 7800X3D virtualized as 8 logical CPUs, iproute2 7.3.0, nftables 1.1.7, and iperf3 3.22.1. The host metadata marks this environment virtualized; these results do not establish native-host performance or physical multi-host acceptance.

The run used one UDP flow, 30-second traffic measurements, three iterations per path, 100 RTT probes, a 30-second idle warmup and 60-second idle sample, and 20 endpoint iterations. All six scenarios passed. The complete schema-versioned JSON data, logs, and manifest are stored alongside this file.

| Scenario | WSL2 result |
| --- | --- |
| Idle agent | 7.61 MiB RSS; 0.0167% of one logical core over 60 seconds |
| Local routing, IPv4 | vNET 845.2 Mbit/s; filtered Linux router baseline 843.6 Mbit/s (0.997 ratio); vNET/routed Linux ratio 0.725 |
| Local routing, IPv6 | vNET 767.5 Mbit/s; filtered Linux router baseline 775.6 Mbit/s (0.984 ratio); vNET/routed Linux ratio 0.709 |
| WireGuard overlay, IPv4 | 774.1 Mbit/s median; RTT p95 0.682 ms; no probe loss |
| WireGuard overlay, IPv6 | 682.3 Mbit/s median; RTT p95 0.713 ms; no probe loss |
| IPv4 gateway NAT | 785.0 Mbit/s median; RTT p95 0.027 ms; no probe loss |
| Default-deny filtering, IPv4 | 846.3 Mbit/s median; RTT p95 0.024 ms; no probe loss |
| Default-deny filtering, IPv6 | 825.7 Mbit/s median; RTT p95 0.027 ms; no probe loss |
| Endpoint creation | accepted-to-reconciled p95 191.39 ms; CLI end-to-end p95 214.13 ms |

The proposed routing ratio against the filtered Linux reference was above 0.95 for both address families in this WSL2 run. The vNET-to-routed-Linux ratio is 0.725 for IPv4 and 0.709 for IPv6; that comparison includes the additional routing topology and should not be read as an equivalent-policy overhead measurement. These are virtualized observations only. Dedicated native-host performance and physical two-host WireGuard acceptance remain open.
