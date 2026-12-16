import json
import os
import shutil
import signal
import subprocess
import sys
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
                'result "$2/routing-ipv4.json" native_routing_comparison ipv4\n'
                'if [[ "${FAIL_ROUTING:-0}" == 1 ]]; then exit 42; fi\n'
                'result "$2/routing-ipv6.json" native_routing_comparison ipv6'
            ),
            "overlay.sh": (
                'result "$1/overlay-ipv4.json" wireguard_overlay ipv4\n'
                'if [[ "${CORRUPT_OVERLAY:-0}" == 1 ]]; then\n'
                '  printf broken > "$1/overlay-ipv6.json"\n'
                'else\n'
                '  result "$1/overlay-ipv6.json" wireguard_overlay "${OVERLAY_V6_FAMILY-ipv6}"\n'
                'fi'
            ),
            "gateway.sh": (
                'if [[ "$1" == nat ]]; then\n'
                '  result "$2/gateway-nat-ipv4.json" gateway_ipv4_nat "${NAT_FAMILY-ipv4}"\n'
                'else\n'
                '  result "$2/gateway-filtering-ipv4.json" gateway_default_deny_filtering ipv4\n'
                '  result "$2/gateway-filtering-ipv6.json" gateway_default_deny_filtering ipv6\n'
                'fi'
            ),
            "endpoint_creation.sh": 'result "$3" local_endpoint_creation "${ENDPOINT_FAMILY-ipv4}"',
        }.items():
            (scripts / name).write_text(
                "set -eu\n"
                'result() {\n'
                '  local family=""\n'
                '  if [[ -n "${3:-}" ]]; then printf -v family \',"family":"%s"\' "$3"; fi\n'
                '  printf \'{"schema_version":1,"host":{},"scenario":{"name":"%s"%s},'
                '"samples":[],"summary":{}}\\n\' "$2" "$family" >"$1"\n'
                '}\n' + body + "\n",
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

    def test_address_family_must_match_the_expected_file(self):
        result = self.run_suite("overlay", "gateway-nat", "endpoint-creation", "idle-agent",
                                OVERLAY_V6_FAMILY="ipv4", NAT_FAMILY="", ENDPOINT_FAMILY="ipv6")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        _, manifest = self.manifest()
        overlay, nat, endpoint, idle = manifest["samples"]
        self.assertEqual(overlay["results"], ["overlay-ipv4.json"])
        self.assertIn("expected family ipv6, got ipv4", overlay["errors"][0])
        self.assertEqual(nat["results"], [])
        self.assertIn("expected family ipv4, got none", nat["errors"][0])
        self.assertEqual(endpoint["results"], [])
        self.assertIn("expected family ipv4, got ipv6", endpoint["errors"][0])
        self.assertEqual(idle["status"], "passed")

    @unittest.skipUnless(sys.platform == "linux", "requires Linux process groups")
    def test_interrupt_stops_real_routing_shell_during_ipv4(self):
        scripts = self.runner.parent
        for script in ("routing.sh", "topology_common.sh", "offered_rate.py"):
            shutil.copyfile(SOURCE / script, scripts / script)
        fixture_tools = self.workspace / "tools"
        fixture_tools.mkdir()
        lifecycle = self.workspace / "lifecycle.log"
        marker = self.workspace / "routing-ready"
        python = """\
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

output, family = sys.argv[1:3]
Path(output).write_text(json.dumps({
    "schema_version": 1, "host": {}, "samples": [], "summary": {},
    "scenario": {"name": "native_routing_comparison", "family": family},
}))
with subprocess.Popen(["sleep", "3"]) as worker:
    def interrupted(signum, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        sys.exit(128 + signum)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        if family == "ipv4":
            Path(os.environ["PAUSE_MARKER"]).touch()
        worker.wait()
    finally:
        code = worker.wait(timeout=4)
        Path(os.environ["LIFECYCLE"]).open("a").write(f"measurement child reaped: {code}\\n")
"""
        for name, script in {
            "id": "printf '0\\n'\n",
            "ip": "exit 0\n",
            "iperf3": "exit 0\n",
            "ping": "exit 0\n",
            "vnet": (
                'case "$3 $4" in\n'
                '  "apply "*) printf \'apply %s\\n\' "$4" >>"$LIFECYCLE"; '
                'if grep -q fd42 "$4"; then echo IPv6-started >>"$LIFECYCLE"; fi ;;\n'
                '  "endpoint list") printf \'[{"name":"client","address":"10.248.1.2"},'
                '{"name":"server","address":"10.248.2.2"}]\\n\' ;;\n'
                '  "endpoint namespace") printf "fixture-%s\\n" "$6" ;;\n'
                '  "network delete") echo cleaned >>"$LIFECYCLE" ;;\n'
                'esac\n'
            ),
            "python3": (
                'if [[ "$1" == - && "${2:-}" == */routing-*.json ]]; then\n'
                f'  exec "{sys.executable}" -c \'{python}\' "${{@:2}}"\n'
                'fi\n'
                f'exec "{sys.executable}" "$@"\n'
            ),
        }.items():
            path = fixture_tools / name
            path.write_text("#!/usr/bin/env bash\nset -eu\n" + script, encoding="utf-8")
            path.chmod(0o700)

        environment = {
            **os.environ, "PATH": f"{fixture_tools}:{os.environ['PATH']}",
            "LIFECYCLE": str(lifecycle), "PAUSE_MARKER": str(marker),
        }
        with subprocess.Popen(
            ["bash", self.runner, "--output-dir", self.output, "--vnet-binary", fixture_tools / "vnet",
             "routing", "idle-agent"],
            cwd=self.workspace, env=environment, start_new_session=True,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as process:
            start = time.monotonic()
            while not marker.exists() and process.poll() is None and time.monotonic() - start < 5:
                time.sleep(0.025)
            self.assertTrue(marker.exists(), process.communicate(timeout=8) if process.poll() is not None else "")
            process.terminate()
            stdout, stderr = process.communicate(timeout=12)
            self.assertEqual(process.returncode, 128 + signal.SIGTERM, stdout + stderr)

        directory, manifest = self.manifest()
        routing, = manifest["samples"]
        self.assertEqual(routing["status"], "interrupted")
        self.assertEqual(routing["results"], ["routing-ipv4.json"])
        self.assertEqual(manifest["summary"]["not_run"], 1)
        self.assertFalse((directory / "routing-ipv6.json").exists())
        state = lifecycle.read_text()
        self.assertIn("cleaned", state)
        self.assertRegex(state, rf"measurement child reaped: (?:0|{-signal.SIGTERM})",
                         (directory / "routing.log").read_text())
        self.assertNotIn("IPv6-started", state)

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
