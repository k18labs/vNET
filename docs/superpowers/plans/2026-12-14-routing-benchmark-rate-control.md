# Routing Benchmark Offered-Rate Control Plan

**Spec:** [2026-12-14-routing-benchmark-rate-control-design.md](../specs/2026-12-14-routing-benchmark-rate-control-design.md)

## Task 1: Validate and propagate a bounded offered rate

- [x] Add tests for supported and rejected rate values.
- [x] Implement the shared bounded iperf rate validator.
- [x] Wire `VNET_BENCH_UDP_RATE` into routing, overlay, and gateway measurements.
- [x] Add `topology_result.py --offered-rate` with CLI-over-environment precedence.
- [x] Verify invalid configuration is rejected before measurement setup.

## Task 2: Document and measure

- [x] Document supported syntax, default, and interpretation caveat.
- [x] Run focused rate-validation and shell-preflight checks.
- [x] Run the full benchmark harness regression suite, formatting, and diff checks.
- [x] Preserve the WSL release rate sweep outputs and summarize low-loss and saturation samples.
- [ ] Commit and push the benchmark control and evidence.
