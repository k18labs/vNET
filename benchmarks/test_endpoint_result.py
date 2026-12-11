import json
import os
import secrets
import subprocess
import tempfile
import unittest
from pathlib import Path

from benchmarks.endpoint_result import (
    TIMING_FILE_ENV,
    endpoint_sample,
    read_accepted_ns,
    summarize_endpoint_samples,
)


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


@unittest.skipUnless(os.environ.get("VNET_BENCH_ENDPOINT_TEST_BINARY"),
                     "set VNET_BENCH_ENDPOINT_TEST_BINARY on privileged Linux")
class EndpointCliTimingTests(unittest.TestCase):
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
