# Routing Benchmark Offered-Rate Control

**Status:** Approved within the active full vNET build authorization
**Date:** 2026-12-14

## Intent

The release benchmark showed that the 10 Gbit/s offered rate saturates the WSL host and causes high packet loss on both the plain Linux veth baseline and vNET path. Add an explicit offered-rate control so operators can measure a low-loss sweep and distinguish a saturated sender from an underloaded path.

## Design

- Keep the existing 10 Gbit/s per-flow default unchanged.
- Accept `VNET_BENCH_UDP_RATE` across routing, WireGuard, and gateway throughput scenarios.
- Accept a `--offered-rate` override in `topology_result.py`; an explicit option overrides the environment.
- Restrict values to positive integer iperf rates with optional `K`, `M`, or `G` suffix, capped at `1000G`.
- Preserve the configured rate in each result's `offered_udp_rate` field.
- Document that low-rate measurements below saturation do not establish maximum throughput or the routing target.

## Acceptance

- Valid rates are accepted and malformed, zero, and over-limit values fail before network mutation.
- The environment setting reaches routing and topology-based scenarios; the explicit flag overrides it.
- Existing defaults and result schema remain unchanged.
- Unit, shell-preflight, benchmark harness, and WSL rate-sweep checks pass.

## Limits

This setting improves diagnosis but does not fix dataplane performance. WSL results remain virtualized evidence. A controlled topology comparison and native-host run are still needed to attribute the routing gap.
