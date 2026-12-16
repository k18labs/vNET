# Current release build endpoint and idle measurements

The release binaries were built from vNET commit `d31bb1e87676a58caaecdd96e006da362bf6cdbe` with Rust 1.89. On 2026-12-16, the endpoint scenario used 20 samples from a freshly applied empty network per sample. The idle agent scenario used a 30-second warmup followed by a 60-second observation against an empty local database.

| Metric | Result | Design target |
|---|---:|---:|
| Endpoint accepted-to-reconciled median | 152.08 ms | ≤ 250 ms |
| Endpoint accepted-to-reconciled p95 | 184.67 ms | ≤ 250 ms |
| Endpoint CLI end-to-end p95 | 214.11 ms | Diagnostic |
| Idle agent RSS after warmup | 7,159,808 bytes (6.83 MiB) | ≤ 32 MB |
| Idle agent CPU over 60 seconds | 0.0167% of one logical core | ≤ 1% |

The host was a privileged Debian 12 container on WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`, with an AMD Ryzen 7 7800X3D virtualized as 8 logical CPUs, iproute2 6.1.0, nftables 1.0.6, and iperf3 3.12. The result metadata marks it virtualized. These results meet the numeric targets in this environment, but do not establish native-host performance.
