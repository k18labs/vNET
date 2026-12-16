# Current build benchmark smoke

This run exercised all six benchmark scenarios using release binaries built from vNET commit `d31bb1e87676a58caaecdd96e006da362bf6cdbe` with Rust 1.89. The complete runner manifest records six passed scenarios and no failures.

The host was a privileged Debian 12 container on WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`, using iproute2 6.1.0, nftables 1.0.6, and iperf3 3.12. The result metadata correctly marks the environment virtualized.

This was a harness smoke, not a throughput or latency benchmark: traffic scenarios used one-second samples, one iteration, and a one-second warmup; the idle sample lasted two seconds; endpoint creation used three iterations. See the separate [endpoint and idle target sample](../2026-12-16-current-build-targets-docker-wsl2/README.md) for longer measurements. Neither run establishes native-host performance.
