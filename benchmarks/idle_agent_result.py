"""Measure a local vnet-agent polling an empty desired-state database."""

from __future__ import annotations

import argparse
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from benchmarks.common import write_result
from benchmarks.local_process import REPO_ROOT, StopRequest, executable


@dataclass(frozen=True)
class ProcessStat:
    cpu_ticks: int
    rss_pages: int
    start_ticks: int


def parse_process_stat(text: str) -> ProcessStat:
    # The parenthesized comm field may contain whitespace and parentheses.
    _, separator, suffix = text.rpartition(")")
    fields = suffix.split()
    if not separator or len(fields) < 22 or fields[0] in {"Z", "X", "x"}:
        raise ValueError("agent process is gone or /proc process stats are malformed")
    user_ticks, system_ticks = int(fields[11]), int(fields[12])
    start_ticks, rss_pages = int(fields[19]), int(fields[21])
    if min(user_ticks, system_ticks, start_ticks, rss_pages) < 0:
        raise ValueError("invalid negative /proc process metric")
    return ProcessStat(user_ticks + system_ticks, rss_pages, start_ticks)


def idle_sample(start: ProcessStat, finish: ProcessStat, *, elapsed_seconds: float,
                tick_rate: int, page_bytes: int) -> dict[str, float | int]:
    if start.start_ticks != finish.start_ticks:
        raise ValueError("agent process changed during sampling")
    if not math.isfinite(elapsed_seconds) or elapsed_seconds <= 0 or min(tick_rate, page_bytes) <= 0:
        raise ValueError("invalid agent measurement interval or host units")
    delta = finish.cpu_ticks - start.cpu_ticks
    if delta < 0:
        raise ValueError("agent CPU time decreased during sampling")
    cpu_seconds = delta / tick_rate
    return {
        "rss_bytes_after_warmup": start.rss_pages * page_bytes,
        "cpu_seconds": cpu_seconds,
        "cpu_percent_one_logical_core": 100 * cpu_seconds / elapsed_seconds,
        "observation_seconds": elapsed_seconds,
    }


def observe_agent(agent: subprocess.Popen, log: Path, stop: StopRequest,
                  warmup: int, duration: int) -> dict[str, float | int]:
    def check_running():
        stop.check()
        if (status := agent.poll()) is not None:
            detail = log.read_text(encoding="utf-8", errors="replace").strip()
            raise ValueError(f"agent exited before sampling completed (exit {status}): {detail}")

    deadline = time.monotonic() + 30
    while "vnet-agent reconciling local desired state" not in log.read_text(
        encoding="utf-8", errors="replace",
    ):
        check_running()
        if time.monotonic() >= deadline:
            raise ValueError("agent did not report local reconciliation startup within 30 seconds")
        time.sleep(0.05)

    def wait_until(deadline):
        while (remaining := deadline - time.monotonic()) > 0:
            check_running()
            time.sleep(min(remaining, 0.1))
        check_running()

    def observe():
        observed_at = time.monotonic()
        return observed_at, parse_process_stat(Path(f"/proc/{agent.pid}/stat").read_text())

    wait_until(time.monotonic() + warmup)
    started_at, start = observe()
    wait_until(started_at + duration)
    finished_at, finish = observe()
    return idle_sample(
        start, finish, elapsed_seconds=finished_at - started_at,
        tick_rate=os.sysconf("SC_CLK_TCK"), page_bytes=os.sysconf("SC_PAGE_SIZE"),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", nargs="?", type=executable, default=str(REPO_ROOT / "target/release/vnet-agent"))
    parser.add_argument("warmup_seconds", nargs="?", type=int, default=30)
    parser.add_argument("sample_seconds", nargs="?", type=int, default=60)
    parser.add_argument("output", nargs="?", type=Path, default=REPO_ROOT / "target/benchmarks/idle-agent.json")
    args = parser.parse_args()
    if platform.system() != "Linux":
        parser.error("idle process sampling requires Linux /proc")
    if not 0 <= args.warmup_seconds <= 3600 or not 1 <= args.sample_seconds <= 3600:
        parser.error("warmup must be 0 to 3600 seconds and sample duration 1 to 3600 seconds")

    stop = StopRequest()
    with tempfile.TemporaryDirectory(prefix="vnetbench-idle-") as directory:
        log = Path(directory) / "agent.log"
        environment = {key: value for key, value in os.environ.items() if not key.startswith("VNET_REMOTE_")}
        with log.open("wb") as stderr:
            agent = subprocess.Popen(
                [args.agent, "--db", Path(directory) / "vnet.db", "--interval-ms", "1000"],
                env=environment, stdout=subprocess.DEVNULL, stderr=stderr, start_new_session=True,
            )
            try:
                sample = observe_agent(agent, log, stop, args.warmup_seconds, args.sample_seconds)
            finally:
                agent.terminate()
                try:
                    agent.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    agent.kill()
                    agent.wait()
    stop.begin_publication()
    scenario = {
        "name": "idle_agent",
        "agent_binary": str(args.agent),
        "desired_state": "empty_local_database",
        "reconciliation_interval_ms": 1000,
        "warmup_seconds": args.warmup_seconds,
        "sample_seconds": args.sample_seconds,
        "cpu_clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
        "rss_page_size_bytes": os.sysconf("SC_PAGE_SIZE"),
    }
    write_result(args.output, scenario, [sample], sample)
    print(f"idle RSS after warmup: {sample['rss_bytes_after_warmup'] / 1024**2:.2f} MiB")
    print(f"idle CPU: {sample['cpu_percent_one_logical_core']:.2f}% of one logical core")
    print(f"result: {args.output}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"idle agent benchmark: {error}")
