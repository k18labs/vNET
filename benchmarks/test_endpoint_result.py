import json
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from benchmarks.endpoint_result import (
    TIMING_FILE_ENV,
    endpoint_sample,
    read_accepted_ns,
    summarize_endpoint_samples,
)
from benchmarks.local_process import REPO_ROOT


class EndpointResultTests(unittest.TestCase):
    def test_preserves_separate_cli_and_reconciled_durations(self):
        samples = [
            endpoint_sample(1, 120_000_000, 90_000_000),
            endpoint_sample(2, 140_000_000, 105_000_000),
        ]
        self.assertEqual(samples[0]["cli_end_to_end_ms"], 120)
        self.assertEqual(samples[0]["accepted_to_reconciled_ms"], 90)
        summary = summarize_endpoint_samples(samples)
        self.assertEqual(summary["cli_end_to_end_ms"]["p95"], 140)
        self.assertEqual(summary["accepted_to_reconciled_ms"]["p95"], 105)

    def test_marks_missing_internal_duration_unavailable(self):
        sample = endpoint_sample(1, 120_000_000, None)
        self.assertEqual(sample["cli_end_to_end_ms"], 120)
        self.assertIsNone(sample["accepted_to_reconciled_ms"])
        self.assertIsNone(summarize_endpoint_samples([sample])["accepted_to_reconciled_ms"])

    def test_rejects_reconciled_duration_longer_than_cli_duration(self):
        with self.assertRaisesRegex(ValueError, "cannot exceed"):
            endpoint_sample(1, 90_000_000, 120_000_000)

    def test_reads_the_sidecar_as_nanoseconds_and_rejects_invalid_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duration"
            self.assertIsNone(read_accepted_ns(path))
            path.write_text("90000000\n", encoding="utf-8")
            self.assertEqual(read_accepted_ns(path), 90_000_000)
            path.write_text("90ms\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "accepted-to-reconciled"):
                read_accepted_ns(path)


@unittest.skipUnless(sys.platform == "linux", "requires Linux executable scripts and signals")
class EndpointCleanupTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.binary = self.directory / "fixture-vnet"
        self.binary.write_text(f"#!{sys.executable}\n" + """
import os
import signal
import sys
from pathlib import Path

database = Path(sys.argv[2])
command = sys.argv[7:]
if command[0] == "apply":
    database.write_text("desired network")
elif command[:2] == ["endpoint", "create"]:
    database.write_text("desired endpoint")
    if os.environ["MEASUREMENT"] == "cancel":
        os.kill(os.getppid(), signal.SIGTERM)
    elif os.environ["MEASUREMENT"] == "fail":
        sys.exit(77)
elif command[:2] == ["network", "delete"]:
    if os.environ["TEARDOWN"] == "fail":
        print("injected teardown error", file=sys.stderr)
        sys.exit(42)
    database.unlink()
else:
    sys.exit(88)
""")
        self.binary.chmod(0o700)

    def run_measurement(self, measurement, teardown, *, interrupt_publication=False, iterations=3):
        output = self.directory / "benchmark.json"
        output.write_text('{"previous": true}\n')
        return subprocess.run(
            [sys.executable, "-B", "-c", """
import os
import signal
import sys
from benchmarks import common, endpoint_result

# The benchmark still launches and manages real subprocesses. Only the CLI's
# host prerequisites and optional host-metadata interruption are simulated.
endpoint_result.os.geteuid = lambda: 0
endpoint_result.shutil.which = lambda tool: tool
if os.environ["INTERRUPT_PUBLICATION"] == "yes":
    def interrupt_metadata():
        os.kill(os.getpid(), signal.SIGTERM)
        return {}
    common.host_metadata = interrupt_metadata
if sys.argv[2] == "4":
    ticks = iter((0, 10_000_000, 20_000_000, 40_000_000,
                  50_000_000, 80_000_000, 90_000_000, 130_000_000))
    endpoint_result.time.perf_counter_ns = lambda: next(ticks)
sys.argv = ["endpoint_creation", *sys.argv[1:]]
try:
    endpoint_result.main()
except (OSError, ValueError, endpoint_result.subprocess.SubprocessError) as error:
    sys.exit(str(error))
""", str(self.binary), str(iterations), str(output)],
            cwd=REPO_ROOT,
            env={**os.environ, "TMPDIR": str(self.directory), "MEASUREMENT": measurement,
                 "TEARDOWN": teardown, "INTERRUPT_PUBLICATION": "yes" if interrupt_publication else "no"},
            text=True, capture_output=True, timeout=15,
        )

    def test_failed_cleanup_retains_database_regardless_of_measurement_outcome(self):
        for outcome in ("cancel", "fail", "complete"):
            with self.subTest(outcome=outcome):
                before = set(self.directory.iterdir())
                result = self.run_measurement(outcome, "fail")
                workspaces = {p for p in self.directory.iterdir() if p.is_dir()} - before
                self.assertEqual(len(workspaces), 1, result.stderr)
                workspace, = workspaces
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((workspace / "vnet.db").read_text(), "desired endpoint")
                self.assertIn("injected teardown error", (workspace / "teardown.log").read_text())
                self.assertIn(str(workspace), result.stderr)
                self.assertEqual(json.loads((self.directory / "benchmark.json").read_text()), {"previous": True})

    def test_cancellation_after_confirmed_cleanup_leaves_no_recovery_state(self):
        result = self.run_measurement("cancel", "complete")
        self.assertEqual(result.returncode, 128 + signal.SIGTERM, result.stderr)
        self.assertFalse(any(path.is_dir() for path in self.directory.iterdir()))

    def test_signal_during_publication_preserves_previous_result(self):
        result = self.run_measurement("complete", "complete", interrupt_publication=True)
        self.assertEqual(result.returncode, 128 + signal.SIGTERM, result.stderr)
        self.assertEqual(json.loads((self.directory / "benchmark.json").read_text()), {"previous": True})

    def test_even_sample_median_agrees_in_terminal_and_json(self):
        result = self.run_measurement("complete", "complete", iterations=4)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads((self.directory / "benchmark.json").read_text())
        self.assertEqual(payload["summary"]["cli_end_to_end_ms"]["median"], 25)
        self.assertIn("median: 25.00 ms", result.stdout)

    def test_wrappers_ignore_benchmarks_package_in_callers_working_directory(self):
        trap = self.directory / "benchmarks"
        trap.mkdir()
        (trap / "__init__.py").write_text("raise SystemExit('unexpected caller package import')\n")
        for script in ("endpoint_creation.sh", "idle_agent.sh"):
            with self.subTest(script=script):
                result = subprocess.run(
                    ["bash", REPO_ROOT / "benchmarks" / script, "--help"], cwd=self.directory,
                    text=True, capture_output=True, timeout=5,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("usage:", result.stdout)


@unittest.skipUnless(os.environ.get("VNET_BENCH_ENDPOINT_TEST_BINARY"),
                     "set VNET_BENCH_ENDPOINT_TEST_BINARY on privileged Linux")
class EndpointCliTimingTests(unittest.TestCase):
    def test_benchmark_leaves_writer_lock_but_removes_its_network(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        lock_dir = Path("/run/vnet-writers")
        preceding_locks = set(lock_dir.glob("vnet-r-*"))
        result = subprocess.run(
            ["bash", REPO_ROOT / "benchmarks/endpoint_creation.sh",
             os.environ["VNET_BENCH_ENDPOINT_TEST_BINARY"], "3", "result.json"],
            cwd=directory, env={**os.environ, "TMPDIR": str(directory)},
            text=True, capture_output=True, timeout=25,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(directory.iterdir()), [directory / "result.json"])
        retained = set(lock_dir.glob("vnet-r-*")) - preceding_locks
        self.assertEqual(len(retained), 1, retained)
        lock, = retained
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
        namespaces = subprocess.run(["ip", "-j", "netns", "list"], check=True, capture_output=True)
        self.assertNotIn(lock.name, {entry["name"] for entry in json.loads(namespaces.stdout)})

    def test_timing_sidecar_does_not_change_the_endpoint_cli_contract(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        network = f"benchmark-{secrets.token_hex(8)}"
        cli = [
            os.environ["VNET_BENCH_ENDPOINT_TEST_BINARY"], "--db", directory / "vnet.db",
            "--identity-db", directory / "identity.db", "--helper-socket", directory / "helper.sock",
        ]
        config = directory / "network.toml"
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
        environment = dict(os.environ)
        environment.pop(TIMING_FILE_ENV, None)

        def run(*args, env=environment, check=True):
            return subprocess.run(
                [*cli, *args], env=env, check=check, capture_output=True, text=True, timeout=20,
            )

        run("apply", config)
        self.addCleanup(run, "network", "delete", network)
        plain = run("endpoint", "create", network, "bench", "plain")
        timing = directory / "timing"
        timing_env = {**environment, TIMING_FILE_ENV: str(timing)}
        invalid = run("endpoint", "create", network, "missing", "invalid", env=timing_env, check=False)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertFalse(timing.exists())

        timed = run("endpoint", "create", network, "bench", "timed", env=timing_env)
        self.assertEqual(set(json.loads(plain.stdout)), set(json.loads(timed.stdout)))
        self.assertEqual(plain.stderr, timed.stderr)
        self.assertGreater(read_accepted_ns(timing), 0)
        self.assertEqual(timing.stat().st_mode & 0o777, 0o600)
        namespace = run("endpoint", "namespace", network, "timed").stdout.strip()
        subprocess.run(["ip", "-n", namespace, "link", "show", "eth0"], check=True, capture_output=True)

        original_timing = timing.read_bytes()
        retained = run("endpoint", "create", network, "bench", "retained", env=timing_env)
        self.assertEqual(set(json.loads(plain.stdout)), set(json.loads(retained.stdout)))
        self.assertEqual(plain.stderr, retained.stderr)
        self.assertEqual(timing.read_bytes(), original_timing)
