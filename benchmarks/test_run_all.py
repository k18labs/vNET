import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


SOURCE = Path(__file__).resolve().parent


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires bash on POSIX")
class BenchmarkRunnerTests(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(self.enterContext(tempfile.TemporaryDirectory()))
        scripts = self.workspace / "benchmarks"
        scripts.mkdir()
        for name in ("run_all.sh", "run_all.py", "common.py", "local_process.py"):
            path = SOURCE / name
            if path.exists():
                shutil.copyfile(path, scripts / name)
        self.runner = scripts / "run_all.sh"
        self.output = self.workspace / "suite results"
        for name, body in {
            "idle_agent.sh": (
                'result "$4" idle_agent\n'
                'if [[ -n "${PAUSE_MARKER:-}" ]]; then\n'
                '  trap \'exit 143\' TERM\n'
                '  touch "$PAUSE_MARKER"\n'
                '  while true; do sleep 0.1; done\n'
                'fi'
            ),
            "routing.sh": (
                'result "$2/routing-ipv4.json" native_routing_comparison\n'
                'if [[ "${FAIL_ROUTING:-0}" == 1 ]]; then exit 42; fi\n'
                'result "$2/routing-ipv6.json" native_routing_comparison'
            ),
            "overlay.sh": (
                'result "$1/overlay-ipv4.json" wireguard_overlay\n'
                'if [[ "${CORRUPT_OVERLAY:-0}" == 1 ]]; then\n'
                '  printf broken > "$1/overlay-ipv6.json"\n'
                'else\n'
                '  result "$1/overlay-ipv6.json" wireguard_overlay\n'
                'fi'
            ),
            "gateway.sh": (
                'if [[ "$1" == nat ]]; then\n'
                '  result "$2/gateway-nat-ipv4.json" gateway_ipv4_nat\n'
                'else\n'
                '  result "$2/gateway-filtering-ipv4.json" gateway_default_deny_filtering\n'
                '  result "$2/gateway-filtering-ipv6.json" gateway_default_deny_filtering\n'
                'fi'
            ),
            "endpoint_creation.sh": 'result "$3" local_endpoint_creation',
        }.items():
            (scripts / name).write_text(
                "set -eu\n"
                'result() { printf \'{"schema_version":1,"host":{},"scenario":{"name":"%s"},'
                '"samples":[],"summary":{}}\\n\' "$2" >"$1"; }\n' + body + "\n",
                encoding="utf-8",
            )

    def run_suite(self, *selection, **environment):
        return subprocess.run(
            ["bash", self.runner, "--output-dir", self.output, *selection],
            cwd=self.workspace, env={**os.environ, **environment},
            text=True, capture_output=True, timeout=15,
        )

    def manifest(self):
        paths = list(self.output.glob("run-*/manifest.json"))
        self.assertEqual(len(paths), 1, paths)
        return paths[0].parent, json.loads(paths[0].read_text())

    def test_runs_only_selected_scenarios_and_links_their_results(self):
        result = self.run_suite("overlay", "idle-agent")
        self.assertEqual(result.returncode, 0, result.stderr)
        directory, manifest = self.manifest()
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual([entry["name"] for entry in manifest["samples"]], ["overlay", "idle-agent"])
        referenced = set()
        for sample in manifest["samples"]:
            self.assertEqual(sample["status"], "passed")
            for result_path in sample["results"]:
                self.assertFalse(Path(result_path).is_absolute())
                self.assertTrue((directory / result_path).is_file())
                referenced.add(result_path)
        self.assertEqual(referenced, {"overlay-ipv4.json", "overlay-ipv6.json", "idle-agent.json"})
        self.assertEqual({p.name for p in directory.glob("*.json")}, {*referenced, "manifest.json"})

    def test_preserves_partial_results_and_runs_later_scenarios_after_failure(self):
        result = self.run_suite("routing", "gateway", "endpoint-creation", FAIL_ROUTING="1")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        directory, manifest = self.manifest()
        entries = {run["name"]: run for run in manifest["samples"]}
        self.assertEqual(entries["routing"]["status"], "failed")
        self.assertEqual(entries["routing"]["exit_code"], 42)
        self.assertEqual(entries["routing"]["results"], ["routing-ipv4.json"])
        self.assertTrue((directory / "routing-ipv4.json").is_file())
        self.assertFalse((directory / "routing-ipv6.json").exists())
        self.assertEqual(entries["gateway-nat"]["status"], "passed")
        self.assertEqual(entries["gateway-filtering"]["status"], "passed")
        self.assertEqual(entries["endpoint-creation"]["status"], "passed")
        self.assertEqual(manifest["summary"]["failed"], 1)

    def test_unknown_scenario_leaves_output_root_untouched(self):
        result = self.run_suite("overlay", "unknown")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(self.output.exists())

    def test_malformed_result_is_reported_and_not_referenced(self):
        result = self.run_suite("overlay", "idle-agent", CORRUPT_OVERLAY="1")
        self.assertEqual(result.returncode, 1, result.stderr)
        directory, manifest = self.manifest()
        overlay, idle = manifest["samples"]
        self.assertEqual(overlay["status"], "failed")
        self.assertEqual(overlay["exit_code"], 0)
        self.assertEqual(overlay["results"], ["overlay-ipv4.json"])
        self.assertIn("overlay-ipv6.json:", overlay["errors"][0])
        self.assertTrue((directory / "overlay-ipv6.json").exists())
        self.assertEqual(idle["status"], "passed")

    def test_sigterm_stops_selection_and_keeps_published_results_in_manifest(self):
        marker = self.workspace / "child-ready"
        with subprocess.Popen(
            ["bash", self.runner, "--output-dir", self.output, "idle-agent", "routing"],
            cwd=self.workspace, env={**os.environ, "PAUSE_MARKER": str(marker)},
            start_new_session=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as process:
            try:
                start = time.monotonic()
                while not marker.exists() and process.poll() is None:
                    self.assertLess(time.monotonic() - start, 5)
                    time.sleep(0.025)
                self.assertTrue(marker.exists())
                process.terminate()
                stdout, stderr = process.communicate(timeout=8)
                self.assertEqual(process.returncode, 128 + signal.SIGTERM, stdout + stderr)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=8)
        _, manifest = self.manifest()
        idle, = manifest["samples"]
        self.assertEqual(idle["status"], "interrupted")
        self.assertEqual(idle["results"], ["idle-agent.json"])
        self.assertEqual(manifest["summary"]["not_run"], 1)
