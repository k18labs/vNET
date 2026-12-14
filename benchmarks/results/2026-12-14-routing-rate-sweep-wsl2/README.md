# WSL2 routing offered-rate sweep

These exploratory runs used Ubuntu 24.04.5 LTS on WSL2 Linux 6.18.58.1, an AMD Ryzen 7 7800X3D virtualized as 8 logical CPUs, iperf3 3.16, one flow, one second of warmup, one second of measurement per sample, and three RTT probes. Rates are per-flow offered UDP rates. The 400M, 500M, and 600M runs contain one sample per datapath; 450M contains five.

| Offered rate | Family | Baseline median Mbps | vNET median Mbps | Ratio | Mean loss baseline / vNET |
| --- | --- | ---: | ---: | ---: | ---: |
| 400M | IPv4 | 399.68 | 399.61 | 1.000 | 0.00% / 0.00% |
| 400M | IPv6 | 398.93 | 399.61 | 1.002 | 0.16% / 0.00% |
| 450M | IPv4 | 449.48 | 437.72 | 0.946 | 0.09% / 1.86% |
| 450M | IPv6 | 446.81 | 391.89 | 0.877 | 1.58% / 2.82% |
| 500M | IPv4 | 499.47 | 412.68 | 0.826 | 0.00% / 3.87% |
| 500M | IPv6 | 499.83 | 407.43 | 0.815 | 0.00% / 3.61% |
| 600M | IPv4 | 390.22 | 298.40 | 0.765 | 34.90% / 49.58% |
| 600M | IPv6 | 599.26 | 395.76 | 0.660 | 0.02% / 33.58% |

The single 400M observations show similar delivered throughput at that offered rate. They do not establish maximum throughput or satisfy the 0.95 target. At 450M, the near-target IPv4 ratio came with packet loss on the vNET path, and IPv6 was below target. At 600M, the WSL sender or datapath was saturated, including substantial loss on the baseline. These short virtualized measurements are diagnostic only; use repeated low-loss samples on native hosts for performance acceptance.

Raw schema-versioned output is preserved in the adjacent JSON files.
