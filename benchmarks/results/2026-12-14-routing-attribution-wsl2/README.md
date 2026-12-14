# Routing topology attribution smoke

This run uses the three-path routing harness on Ubuntu 24.04.5 WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`, virtualized AMD Ryzen 7 7800X3D (8 logical CPUs), iproute2 6.1.0, nftables 1.0.9, and iperf3 3.16. The machine-readable results retain host metadata and per-path packet loss and CPU samples.

The 450 Mbit/s sample used one flow, one second of warmup, one 10-second measurement per path, and five RTT probes. It is a single exploratory run, not a performance acceptance result.

| Family | Direct veth | Routed Linux | vNET | vNET / routed | Packet loss: direct / routed / vNET |
| --- | ---: | ---: | ---: | ---: | ---: |
| IPv4 | 440.1 Mbit/s | 381.7 Mbit/s | 374.6 Mbit/s | 0.981 | 2.2% / 14.6% / 16.8% |
| IPv6 | 252.1 Mbit/s | 447.5 Mbit/s | 382.2 Mbit/s | 0.854 | 44.0% / 0.6% / 3.1% |

The IPv6 direct-veth path had 44% loss while the routed path had 0.6%, so that family clearly varied during sampling. These numbers cannot identify the cause or establish the 95% target. The routed reference provides a better topology comparison; policy overhead still needs an equivalent-policy Linux control and repeated native-host measurements.

The 100 Mbit/s two-second smoke run is not retained here. It validated IPv4 and IPv6 path setup, JSON generation, and namespace cleanup; vNET measured 0.991 and 1.000 of the routed reference respectively.
