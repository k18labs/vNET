# vNET Performance Benchmarks Design

**Status:** Approved for planning
**Date:** 2026-12-11

## Intent

The design sets measurable targets for idle agent resource use, native routing, local endpoint creation, encrypted overlay traffic, NAT, and filtering. Current evidence only measures endpoint creation, so operators cannot compare the other datapaths or distinguish throughput from packet-rate and latency costs.

## Goals

- Provide repeatable, root-run Linux measurements for the performance targets and datapath categories in `DESIGN.md`.
- Keep scenarios independently runnable so one setup failure does not hide results for another datapath.
- Record hardware, distribution, kernel, tool versions, MTU, packet sizes, flow count, throughput, packet rate, latency percentiles, CPU and memory wherever each metric applies.
- Emit machine-readable results alongside concise terminal summaries; label WSL and other virtualized-host results.
- Keep performance results diagnostic. A result on WSL is not evidence of native-host performance.

## Non-goals

- Changing networking behavior to improve benchmark scores.
- Adding a mandatory CI performance threshold before native-host baselines and variance are understood.
- Claiming that benchmark results establish security, correctness, or broad compatibility.
- Replacing the existing endpoint-creation harness before the new suite can produce equivalent measurements.

## Approaches

1. **One combined benchmark command.** Simple invocation and common setup, but a failure in one privileged scenario can prevent unrelated measurements and the orchestration becomes difficult to debug.
2. **Focused scripts with a shared result schema (recommended).** Separate idle-resource, routing, encrypted-overlay, gateway/filtering and endpoint-creation scenarios. Each script records common host metadata and can run independently; the tradeoff is several commands and some shared helper code.
3. **Built-in traffic generator.** Avoids an external tool, but adds custom packet-generation and measurement code that could skew results and increase maintenance.

## Proposed design

- Retain `benchmarks/endpoint_creation.sh` and make its output compatible with a shared JSON result format.
- Add an optional orchestrator that selects scenarios and writes one result document containing metadata, scenario configuration, raw samples and summary statistics.
- Add independently runnable privileged Linux scenarios for:
  - idle `vnet-agent` RSS and CPU over a fixed observation window;
  - native Linux routing baseline versus vNET local routing;
  - encrypted WireGuard overlay routing;
  - IPv4 NAT and default-deny filtering, measured separately;
  - local endpoint creation using the existing harness.
- Use fixed, documented packet sizes and flow counts per run, with warmup followed by measured intervals. Report throughput, packets per second, latency percentiles and CPU for traffic scenarios. Keep IPv4 and IPv6 results separate where supported.
- Capture command versions, kernel, CPU model/count, host virtualization hints, MTU and scenario parameters. Fail a scenario with a clear prerequisite message when a required tool or kernel feature is missing.
- Do not modify production code or add CI pass/fail thresholds in this scope. Document how to run the suite and how to interpret virtualized-host output.

For endpoint creation, the CLI's accepted operation boundary is after argument/configuration validation and immediately before the endpoint mutation begins. The operation reports success only after dataplane reconciliation succeeds; capture that internal duration so CLI process startup is excluded and enforced readiness is included. Also retain end-to-end command latency as a separate diagnostic metric. If the current command path cannot expose this boundary without a user-visible CLI change, keep the existing end-to-end metric and record the target-specific gap instead of presenting it as request-acceptance latency.

For routing comparisons, run the native Linux baseline and vNET scenarios on the same host and kernel with equivalent MTU, address family, packet sizes, flow count, warmup and measured duration. Report the vNET-to-baseline throughput ratio against the proposed 95% target, with each datapath labeled separately. Sample idle RSS after a 30-second warmup and idle CPU over a configurable 60-second window; calculate CPU as a percentage of one logical core using per-process CPU-time deltas.

## Constraints and calls

- Linux with root access is required because scenarios create namespaces, WireGuard links and firewall rules.
- WSL and Docker are available for development and repeatability checks; their measurements must be labeled as virtualized.
- The design owner asked for the design's performance targets to be pursued. Focused scripts are the proposed default because they isolate setup failures and support scenario-specific iteration.
- Traffic-generation tools should be selected from packages readily available on Ubuntu 24.04; the implementation should avoid introducing a Rust runtime dependency.
- Use focused Bash scripts with `iperf3` as the traffic generator; do not implement a custom generator. Keep each scenario independently runnable, with shared metadata and JSON helpers.

## Acceptance

- Each scenario can run independently and cleans all resources it created on success, failure, or interruption.
- A full run emits versioned JSON with host/scenario metadata, raw samples and summaries, plus terminal output suitable for a lab log.
- Repeated runs produce comparable summaries and clearly separate baseline from vNET results.
- Routing baseline and vNET runs use identical declared test conditions; output includes the throughput ratio and separately reports NAT, filtering and encrypted overlay results.
- Endpoint creation reports both internal accepted-operation-to-reconciled duration (when measurable without a user-visible CLI change) and end-to-end CLI latency, without labeling the latter as the design target.
- Idle agent RSS and one-core CPU measurements include their sampling interval and warmup.
- WSL output identifies virtualization and makes no native Linux claim.
- README or benchmark documentation covers prerequisites, commands, outputs, limitations and interpretation of each target.
