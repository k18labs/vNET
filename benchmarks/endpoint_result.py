"""Measure local endpoint creation with fresh state for each sample.

A failed teardown retains the private recovery database. The dataplane's
persistent /run/vnet-writers lock inode is retained even after clean teardown.
"""

from __future__ import annotations

import argparse
import os
import platform
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from benchmarks.common import summarize, write_result
from benchmarks.local_process import REPO_ROOT, StopRequest, executable


TIMING_FILE_ENV = "VNET_BENCH_ENDPOINT_TIMING_FILE"


def read_accepted_ns(path: Path) -> int | None:
    try:
        value = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    if not value.isdecimal():
        raise ValueError("invalid accepted-to-reconciled duration in timing file")
    return int(value)


def endpoint_sample(iteration: int, cli_ns: int, accepted_ns: int | None) -> dict:
    if cli_ns <= 0 or (accepted_ns is not None and accepted_ns < 0):
        raise ValueError("invalid endpoint duration")
    if accepted_ns is not None and accepted_ns > cli_ns:
        raise ValueError("accepted-to-reconciled duration cannot exceed CLI end-to-end duration")
    return {
        "iteration": iteration,
        "cli_end_to_end_ms": cli_ns / 1_000_000,
        "accepted_to_reconciled_ms": accepted_ns / 1_000_000 if accepted_ns is not None else None,
    }


def summarize_endpoint_samples(samples: list[dict]) -> dict:
    internal = [sample["accepted_to_reconciled_ms"] for sample in samples
                if sample["accepted_to_reconciled_ms"] is not None]
    return {
        "cli_end_to_end_ms": summarize([sample["cli_end_to_end_ms"] for sample in samples]),
        "accepted_to_reconciled_ms": summarize(internal) if internal else None,
        "accepted_to_reconciled_status": (
            "available" if len(internal) == len(samples) else "partial" if internal else "unavailable"
        ),
    }


def measure(binary: Path, iterations: int, stop: StopRequest) -> list[dict]:
    workspace = Path(tempfile.mkdtemp(prefix="vnetbench-endpoint-"))
    cleanup_required = False
    try:
        network = f"vnetbench-{secrets.token_hex(8)}"
        config = workspace / "network.toml"
        config.write_text(f'''\
[network]
name = "{network}"
cidr = "10.248.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "bench"
cidr = "10.248.1.0/24"
''', encoding="utf-8")
        cli = [
            binary, "--db", workspace / "vnet.db", "--identity-db", workspace / "identity.db",
            "--helper-socket", workspace / "helper.sock",
        ]
        environment = dict(os.environ)
        environment.pop(TIMING_FILE_ENV, None)
        environment.pop("VNET_PUBLICATION_LOCK_GID", None)

        def run(*command, env=environment, stderr=None):
            return subprocess.run(
                [*cli, *command], env=env, check=True, start_new_session=True,
                stdout=subprocess.DEVNULL, stderr=stderr, timeout=120,
                text=True, errors="replace",
            )

        def remove_network(measurement_error):
            deletion = ("network", "delete", network)
            try:
                result = run(*deletion, stderr=subprocess.PIPE)
            except (OSError, subprocess.SubprocessError) as error:
                stderr = getattr(error, "stderr", None)
                if isinstance(stderr, bytes):
                    stderr = stderr.decode(errors="replace")
                evidence = [f"Network teardown failed: {error}"]
                if measurement_error is not None:
                    evidence.append(f"Measurement stopped with {measurement_error!r}")
                if stderr:
                    evidence.append(stderr.strip())
                recovery = shlex.join(os.fspath(argument) for argument in [*cli, *deletion])
                evidence.append(f"Retry: {recovery}")
                diagnostic = workspace / "teardown.log"
                try:
                    diagnostic.write_text("\n".join(evidence) + "\n", encoding="utf-8")
                except OSError as log_error:
                    evidence.append(f"Could not write {diagnostic}: {log_error}")
                raise ValueError(
                    f"cleanup of benchmark network {network} failed. Retained recovery state in "
                    f"{workspace}.\n" + "\n".join(evidence)
                ) from error
            if result.stderr:
                print(result.stderr, file=sys.stderr, end="")

        samples = []
        for iteration in range(1, iterations + 1):
            stop.check()
            timing = workspace / f"create-{iteration}.ns"
            create_env = {**environment, TIMING_FILE_ENV: str(timing)}
            cleanup_required = True
            try:
                run("apply", config)
                stop.check()
                started = time.perf_counter_ns()
                run("endpoint", "create", network, "bench", f"endpoint-{iteration}", env=create_env)
                elapsed = time.perf_counter_ns() - started
                stop.check()
                samples.append(endpoint_sample(iteration, elapsed, read_accepted_ns(timing)))
            finally:
                remove_network(sys.exception())
                cleanup_required = False
        stop.check()
        return samples
    finally:
        if not cleanup_required:
            shutil.rmtree(workspace)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=executable, default=str(REPO_ROOT / "target/release/vnet"))
    parser.add_argument("iterations", nargs="?", type=int, default=20)
    parser.add_argument("output", nargs="?", type=Path,
                        default=REPO_ROOT / "target/benchmarks/endpoint-creation.json")
    args = parser.parse_args()
    if platform.system() != "Linux" or os.geteuid() != 0:
        parser.error("run as root on Linux (the benchmark creates network namespaces)")
    if not 3 <= args.iterations <= 200:
        parser.error("iterations must be an integer from 3 to 200")
    for tool in ("ip", "nft", "sysctl"):
        if not shutil.which(tool):
            parser.error(f"required tool not found: {tool}")

    stop = StopRequest()
    samples = measure(args.binary, args.iterations, stop)
    summary = summarize_endpoint_samples(samples)
    scenario = {
        "name": "local_endpoint_creation",
        "vnet_binary": str(args.binary),
        "dataplane": "direct_local_reconciliation",
        "family": "ipv4",
        "iterations": args.iterations,
        "setup": "freshly_applied_empty_network_per_sample",
        "accepted_to_reconciled_boundary": "endpoint write start through exact revision reconciliation",
    }
    stop.begin_publication()
    write_result(args.output, scenario, samples, summary)
    cli = summary["cli_end_to_end_ms"]
    print(f"successful endpoint creations: {len(samples)}")
    print(f"min:    {cli['min']:.2f} ms")
    print(f"median: {cli['median']:.2f} ms")
    print(f"p95:    {cli['p95']:.2f} ms")
    print(f"max:    {cli['max']:.2f} ms")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"endpoint creation benchmark: {error}")
