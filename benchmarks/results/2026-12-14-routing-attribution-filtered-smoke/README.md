# Filtered routing benchmark smoke

This run validates the four-path routing benchmark on Ubuntu 24.04.5 WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`, with one 100 Mbit/s UDP flow, one second of warmup, one two-second measurement, and five RTT probes per path. The raw IPv4 and IPv6 JSON files include host metadata and per-path packet loss and CPU metrics.

| Family | Direct veth | Routed, no firewall | Routed, stateful allow | vNET | vNET / filtered |
| --- | ---: | ---: | ---: | ---: | ---: |
| IPv4 | 99.946 Mbit/s | 99.944 Mbit/s | 99.951 Mbit/s | 99.943 Mbit/s | 0.9999 |
| IPv6 | 99.950 Mbit/s | 99.631 Mbit/s | 99.949 Mbit/s | 99.948 Mbit/s | 1.0000 |

These single low-load samples validate namespace setup, routed and filtered traffic, JSON summaries, and cleanup. They do not measure maximum throughput, quantify small policy costs, or establish the native 95% target. Repeat the comparison with longer intervals and several offered rates on dedicated Linux hardware.
