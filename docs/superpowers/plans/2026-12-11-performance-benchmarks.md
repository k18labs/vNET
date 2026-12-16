# vNET Performance Benchmarks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure vNET idle resource use, native routing against a same-host Linux baseline, encrypted overlay, NAT/filtering, and endpoint readiness with repeatable Linux scripts.

**Architecture:** Keep independent Bash scenario scripts and share a Python standard-library module for host metadata, samples, summaries and versioned JSON output. Use `iperf3` for traffic generation and `ip netns`/vNET CLI for topology; cleanup is trap-managed and ownership-scoped. An optional runner aggregates independently produced scenario JSON without coupling setup.

**Tech Stack:** Bash, Python 3 standard library, iproute2, iperf3, nftables, vNET CLI.

**Spec:** [2026-12-11-performance-benchmarks-design.md](../specs/2026-12-11-performance-benchmarks-design.md)

## Global Constraints

- Linux with root access is required for networking scenarios.
- Every scenario remains independently runnable and cleans resources it creates on success, failure, or interruption.
- WSL/virtualized-host results must be labeled and are not evidence of native-host performance.
- Performance results are diagnostic and do not establish correctness, security, or compatibility.
- Do not add CI performance thresholds or production behavior changes.
- Keep IPv4 and IPv6 results distinct where the scenario supports both.
- Report traffic throughput, packet rate when available, RTT latency percentiles, CPU, and declared test conditions; do not compare encrypted traffic to an unencrypted baseline without labeling it.
- Traffic output records iperf3 host/remote CPU utilization when available and explicitly marks unavailable packet-rate metrics.
- Endpoint creation target measures request acceptance through enforced readiness; CLI startup latency is a separate metric.

## Review Focus

- Interrupted runs leave only resources that the script can prove it created; test cleanup after an injected scenario failure.
- Missing tools, root, kernel features, or vNET binary produce actionable prerequisite errors before mutating the host.
- Invalid, non-finite, or missing iperf3 JSON metrics fail the scenario rather than emitting misleading success.
- Baseline and vNET scenarios use identical address family, MTU, packet length, flow count, warmup, and duration.
- WSL/VM detection is recorded as metadata without claiming native Linux results.

---

### Task 1: Add shared result schema and host metadata

**Files:**
- Create: `benchmarks/common.py`
- Test: `benchmarks/test_common.py`

**Interfaces:**
- `host_metadata() -> dict` returns schema version, UTC timestamp, OS/distribution, kernel, CPU model/count, virtualization hints, and versions of available required tools.
- `summarize(samples: list[float]) -> dict` returns count, min, median, p95, max, and arithmetic mean.
- `write_result(path: str, scenario: dict, samples: list[dict], summary: dict) -> None` writes deterministic versioned JSON with host and scenario metadata.

- [x] **Step 1: Write failing tests** for percentile boundary behavior, empty/non-finite samples, required schema fields, and valid JSON serialization.
- [x] **Step 2: Run the focused tests** and confirm missing shared helpers fail.
- [x] **Step 3: Implement shared helpers** using only the Python standard library; use nearest-rank p95 consistently with the endpoint benchmark.
- [x] **Step 4: Run focused tests** and confirm the helpers produce schema version 1. `python -m unittest discover -s benchmarks -p 'test_*.py' -v` — 5 passed.
- [x] **Step 5: Commit shared result support.** `74c31a8`

### Task 2: Benchmark native routing versus vNET local routing

**Files:**
- Create: `benchmarks/routing.sh`
- Create: `benchmarks/iperf_result.py`
- Test: `benchmarks/test_iperf_result.py`
- Test: `benchmarks/test_rtt_result.py`

**Interfaces:**
- `routing.sh [vnet-binary] [output-dir] [ipv4|ipv6|both] [duration-seconds] [parallel-flows]` creates equivalent native and vNET namespace paths and emits one JSON result per family.
- `iperf_result.py` consumes iperf3 JSON and emits validated throughput, retransmits, packets-per-second when supplied, and per-stream measurements.
- `rtt_result.py` consumes `ping` timestamps and emits loss plus min/median/p95/max RTT; routing runs collect the same probe count on both paths.

- [x] **Step 1: Write failing parser tests** for TCP and UDP JSON, malformed output, missing intervals, unit conversion, and RTT loss/percentiles.
- [x] **Step 2: Run the parser tests** and confirm failures identify absent validation. Initial tests failed because the parsers did not exist; reviewer-requested validation cases also failed before their implementations were added.
- [x] **Step 3: Implement iperf and ping parsers** with validation for aggregate and per-stream throughput, retransmit/loss counts, CPU utilization, RTT percentiles, sub-millisecond upper bounds, and sample-count consistency. Packet-rate absence is represented by `packets_per_second_status`.
- [x] **Step 4: Implement routing harness** with fixed defaults (MTU 1500, warmup 5 seconds, throughput measurement 30 seconds, 100 RTT probes, one UDP flow, 1,400-byte payload, 10 Gbit/s offered rate); record all parameters and compute throughput ratio. The TCP control policy is allowed separately from UDP benchmark traffic.
- [x] **Step 5: Run shell syntax and parser tests**; run two short privileged Docker scenarios per IP family. Ubuntu 24.04 Docker on WSL2 kernel 6.18.58 passed both scripts and emitted valid JSON; smoke ratios were 0.565/0.576 for IPv4 and 0.655/0.803 for IPv6, diagnostic only. IPv6 baseline addresses use `nodad` to match vNET's test endpoint address setup. Checked normal cleanup and implemented scoped cleanup of namespace processes.
- [x] **Step 6: Commit routing benchmark.** `ade41d6` — IPv4/IPv6 short privileged Docker smoke runs and shell/parser checks recorded above; output is explicitly virtualized diagnostic evidence.

### Task 3: Measure encrypted overlay and gateway datapaths

**Files:**
- Create: `benchmarks/overlay.sh`
- Create: `benchmarks/gateway.sh`
- Create: `benchmarks/topology_common.sh`
- Create: `benchmarks/topology_result.py`
- Modify: `benchmarks/rtt_result.py`
- Test: `benchmarks/test_rtt_result.py`
- Test: `benchmarks/test_topology_validation.py`

**Interfaces:**
- `overlay.sh` measures explicitly labeled WireGuard encrypted traffic between two router namespaces.
- `gateway.sh [nat|filtering|both]` measures authorized IPv4 NAT separately from default-deny filtering and records policy conditions.
- Both scripts use the shared result schema, validated iperf parser, and matching RTT probe collection.

- [x] **Step 1: Write failing validation tests** for family, MTU, flow-count, and scenario-label mismatch.
- [x] **Step 2: Run focused tests** and confirm invalid configurations are rejected.
- [x] **Step 3: Implement separate scenario topologies** with prerequisite checks and ownership-scoped cleanup. Record WireGuard endpoint and MTU settings, IPv4 masquerade conditions, and the applied nftables policy.
- [x] **Step 4: Run focused tests and shell syntax checks.** Privileged Ubuntu Docker on WSL2 ran both overlay families, IPv4 NAT, and both filtering families. Injected WireGuard and nftables setup errors and sent SIGTERM during iperf3 to verify cleanup.
- [x] **Step 5: Commit overlay and gateway benchmarks.**

### Task 4: Measure idle agent RSS/CPU and improve endpoint benchmark metrics

**Files:**
- Create: `benchmarks/idle_agent.sh`
- Create: `benchmarks/idle_agent_result.py`
- Create: `benchmarks/local_process.py`
- Create: `benchmarks/endpoint_result.py`
- Modify: `benchmarks/endpoint_creation.sh`
- Modify: `crates/controller/src/lib.rs` and `crates/cli/src/main.rs` to expose the operation duration through a private, opt-in benchmark sidecar.
- Test: `benchmarks/test_endpoint_result.py`
- Test: `benchmarks/test_idle_agent_result.py`

**Interfaces:**
- `idle_agent.sh [agent-binary] [warmup-seconds] [sample-seconds] [output.json]` reports RSS after a 30-second default warmup and CPU percent of one logical core over a 60-second default sample.
- `endpoint_creation.sh [vnet-binary] [iterations] [output.json]` records CLI end-to-end latency and internal accepted-to-reconciled duration separately when available.

- [x] **Step 1: Write failing tests** for idle sample calculations and separate endpoint duration fields.
- [x] **Step 2: Run focused tests** and confirm failures expose missing metrics.
- [x] **Step 3: Implement process sampling** from `/proc` and endpoint JSON output while preserving existing human-readable summary.
- [x] **Step 4: Run focused tests and shell syntax checks.** Ubuntu Docker on WSL2 verified opt-in endpoint timing, missing timing with an older CLI, default idle sampling, and agent cleanup after SIGTERM.
- [x] **Step 5: Commit idle and endpoint metrics.**

### Task 5: Add optional runner, documentation and acceptance evidence

**Files:**
- Create: `benchmarks/run_all.sh`
- Create: `benchmarks/run_all.py`
- Create: `benchmarks/README.md`
- Test: `benchmarks/test_run_all.py`
- Modify: `README.md`
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Modify: `DESIGN.md`

**Interfaces:**
- `run_all.sh [scenario ...]` runs selected independent scripts, preserves per-scenario JSON on partial failures, and writes a combined manifest of result files.
- Documentation lists install prerequisites, root requirements, reproducible commands, output schema, metrics, virtual-host caveats, and measured results or explicitly unmeasured targets.

- [x] **Step 1: Write runner tests** for selecting scenarios, preserving successful outputs after another scenario fails, and combined manifest references.
- [x] **Step 2: Run runner tests** and confirm failure on absent runner behavior.
- [x] **Step 3: Implement the runner and document target coverage and limitations.**
- [x] **Step 4: Run shell syntax, Python tests, formatting, and one full available Linux run.** A short privileged Ubuntu Docker run on WSL2 completed all six jobs and emitted nine validated result files plus the manifest.
- [x] **Step 5: Record virtualized evidence and commit.**
- [ ] **Step 6: Push after scoped review and verify PR CI.**
