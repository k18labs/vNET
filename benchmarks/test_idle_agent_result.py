import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from benchmarks.idle_agent_result import idle_sample, parse_process_stat


def process_stat(*, user_ticks, system_ticks, rss_pages, start_ticks=999):
    fields = ["0"] * 22
    fields[0] = "S"
    fields[11] = str(user_ticks)
    fields[12] = str(system_ticks)
    fields[19] = str(start_ticks)
    fields[21] = str(rss_pages)
    return "143 (vnet) test (agent)) " + " ".join(fields)


class IdleAgentResultTests(unittest.TestCase):
    def test_parses_proc_stat_even_when_process_name_contains_parentheses(self):
        result = parse_process_stat(
            process_stat(user_ticks=500, system_ticks=120, rss_pages=3072),
        )
        self.assertEqual((result.cpu_ticks, result.rss_pages, result.start_ticks), (620, 3072, 999))

    def test_reports_warm_rss_and_one_core_cpu_from_observed_elapsed_time(self):
        start = parse_process_stat(process_stat(user_ticks=20, system_ticks=10, rss_pages=3072))
        finish = parse_process_stat(process_stat(user_ticks=210, system_ticks=20, rss_pages=5000))
        sample = idle_sample(start, finish, elapsed_seconds=2.5, tick_rate=100, page_bytes=4096)
        self.assertEqual(sample["rss_bytes_after_warmup"], 12 * 1024**2)
        self.assertEqual(sample["cpu_seconds"], 2)
        self.assertEqual(sample["cpu_percent_one_logical_core"], 80)
        self.assertEqual(sample["observation_seconds"], 2.5)

    def test_does_not_clamp_multithreaded_cpu_to_one_core(self):
        start = parse_process_stat(process_stat(user_ticks=20, system_ticks=10, rss_pages=100))
        finish = parse_process_stat(process_stat(user_ticks=210, system_ticks=20, rss_pages=100))
        sample = idle_sample(start, finish, elapsed_seconds=1, tick_rate=100, page_bytes=4096)
        self.assertEqual(sample["cpu_percent_one_logical_core"], 200)

    def test_rejects_a_different_process_incarnation(self):
        start = parse_process_stat(process_stat(user_ticks=1, system_ticks=2, rss_pages=3))
        finish = parse_process_stat(
            process_stat(user_ticks=4, system_ticks=5, rss_pages=6, start_ticks=1000),
        )
        with self.assertRaisesRegex(ValueError, "process changed"):
            idle_sample(start, finish, elapsed_seconds=1, tick_rate=100, page_bytes=4096)


@unittest.skipUnless(os.environ.get("VNET_BENCH_IDLE_TEST_BINARY"),
                     "set VNET_BENCH_IDLE_TEST_BINARY on Linux")
class IdleAgentLifecycleTests(unittest.TestCase):
    def test_sigterm_cleans_a_real_agent_and_its_database(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        output = directory / "idle.json"
        binary = Path(os.environ["VNET_BENCH_IDLE_TEST_BINARY"]).resolve()
        with subprocess.Popen(
            [sys.executable, "-B", "-m", "benchmarks.idle_agent_result",
             binary, "20", "60", output],
            env={**os.environ, "TMPDIR": str(directory)},
            start_new_session=True,
        ) as benchmark:
            try:
                children = Path(f"/proc/{benchmark.pid}/task/{benchmark.pid}/children")
                deadline = time.monotonic() + 5
                agent = None
                while time.monotonic() < deadline:
                    self.assertIsNone(benchmark.poll())
                    for child in children.read_text().split():
                        child_directory = Path(f"/proc/{child}")
                        try:
                            started_binary = (child_directory / "exe").resolve(strict=True)
                        except (FileNotFoundError, ProcessLookupError):
                            continue
                        if started_binary == binary:
                            agent = child_directory
                            break
                    if agent is not None:
                        break
                    time.sleep(0.025)
                self.assertIsNotNone(agent)
                benchmark.send_signal(signal.SIGTERM)
                self.assertEqual(benchmark.wait(timeout=8), 143)
                self.assertFalse(agent.exists())
                self.assertEqual(list(directory.iterdir()), [])
            finally:
                if benchmark.poll() is None:
                    benchmark.terminate()
                    benchmark.wait(timeout=8)
