import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]


@unittest.skipUnless(platform.system() == "Linux", "requires Linux process groups")
class TopologyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tools = self.temp / "tools"
        self.tools.mkdir()
        self.environment = {
            **os.environ,
            "PATH": f"{self.tools}:{os.environ['PATH']}",
            "TMPDIR": str(self.temp),
        }

    def write_tool(self, name, script):
        path = self.tools / name
        path.write_text(script, encoding="utf-8")
        path.chmod(0o700)

    def run_bash(self, *args):
        return subprocess.run(
            ["bash", *args], cwd=REPO, env=self.environment, capture_output=True,
            text=True, timeout=25, start_new_session=True,
        )

    def test_signal_during_temp_directory_creation_cleans_directory(self):
        # Exercise both direct mkdir and the previous mktemp-based creation boundary.
        self.write_tool("mkdir", """#!/bin/bash
set -e
/usr/bin/mkdir "$@"
kill -s "$CREATE_SIGNAL" 0
""")
        self.write_tool("mktemp", """#!/bin/bash
set -e
created=$(/usr/bin/mktemp "$@")
kill -s "$CREATE_SIGNAL" 0
printf '%s\\n' "$created"
""")
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=signum.name):
                self.environment["CREATE_SIGNAL"] = signum.name.removeprefix("SIG")
                result = self.run_bash("-c", "set -eu; source benchmarks/topology_common.sh; bench_scope")
                self.assertEqual(sorted(self.temp.iterdir()), [self.tools])
                self.assertEqual(result.returncode, 128 + signum, result.stderr)

    def test_routing_rejects_invalid_offered_rate_before_creating_output(self):
        output = self.temp / "not-created"
        self.environment["VNET_BENCH_UDP_RATE"] = "0G"
        result = self.run_bash(
            "benchmarks/routing.sh", "/bin/true", str(output), "ipv4", "1", "1"
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("VNET_BENCH_UDP_RATE is invalid", result.stderr)
        self.assertFalse(output.exists())

    def test_signal_during_namespace_creation_cleans_only_owned_namespaces(self):
        namespaces = self.temp / "namespaces"
        namespaces.mkdir()
        (namespaces / "foreign").mkdir()
        self.environment["FAKE_NETNS"] = str(namespaces)
        self.write_tool("ip", """#!/bin/bash
set -e
case "$1 $2" in
  "netns add")
    mkdir "$FAKE_NETNS/$3"
    if [[ "$3" == interrupted ]]; then
      kill -TERM 0
    fi
    ;;
  "netns del") rmdir "$FAKE_NETNS/$3" ;;
  "netns pids"|"-n first") ;;
  *) exit 2 ;;
esac
""")
        result = self.run_bash(
            "-c", "set -eu; source benchmarks/topology_common.sh; "
            "bench_scope; bench_namespace first; bench_namespace interrupted",
        )
        self.assertEqual(sorted(namespaces.iterdir()), [namespaces / "foreign"])
        self.assertEqual(sorted(self.temp.iterdir()), [namespaces, self.tools])
        self.assertEqual(result.returncode, 143, result.stderr)

    def test_second_cancellation_signal_does_not_interrupt_result_cleanup(self):
        path = self.temp / "result.json"
        previous = '{"schema_version": 1, "scenario": "previous"}'
        path.write_text(previous, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-B", "-c", """
import os
import signal
import sys
from pathlib import Path
from unittest.mock import patch

from benchmarks.common import write_result
from benchmarks.topology_result import interrupt

unlink = Path.unlink

def interrupt_flush(fd):
    os.kill(os.getpid(), signal.SIGINT)

def signal_during_cleanup(path, **kwargs):
    os.kill(os.getpid(), signal.SIGTERM)
    unlink(path, **kwargs)

signal.signal(signal.SIGINT, interrupt)
signal.signal(signal.SIGTERM, interrupt)
with patch("os.fsync", interrupt_flush), patch.object(Path, "unlink", signal_during_cleanup):
    write_result(sys.argv[1], {"name": "replacement"}, [], {})
""", str(path)],
            cwd=REPO, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(path.read_text(encoding="utf-8"), previous)
        self.assertEqual(sorted(self.temp.iterdir()), [path, self.tools])
        self.assertEqual(result.returncode, 130, result.stderr)

    @unittest.skipUnless(os.environ.get("VNET_BENCH_PRIVILEGED_TESTS") == "1",
                         "set VNET_BENCH_PRIVILEGED_TESTS=1 on privileged Linux")
    def test_filtering_rejects_forwarded_denied_request_even_when_reply_is_dropped(self):
        # Allow only the otherwise-denied request. Leave the reverse rules intact.
        self.environment["REAL_NFT"] = shutil.which("nft")
        self.write_tool("nft", f"#!{sys.executable}\n" + """
import os
import subprocess
import sys
from pathlib import Path

if len(sys.argv) == 3 and sys.argv[1] == "-f":
    rules = Path(sys.argv[2]).read_text()
    authorized = [line for line in rules.splitlines()
                  if "ip daddr 198.18.0.2 icmp type echo-request accept" in line]
    assert len(authorized) == 1, rules
    extra = authorized[0].replace("198.18.0.2", "198.18.0.3")
    rules = rules.replace(authorized[0], authorized[0] + "\\n" + extra)
    sys.exit(subprocess.run([os.environ["REAL_NFT"], "-f", "-"], input=rules, text=True).returncode)
os.execv(os.environ["REAL_NFT"], [os.environ["REAL_NFT"], *sys.argv[1:]])
""")
        self.environment.update(
            VNET_BENCH_WARMUP_SECONDS="1", VNET_BENCH_RTT_PROBES="3", VNET_BENCH_ITERATIONS="1",
        )
        result = self.run_bash("benchmarks/gateway.sh", "filtering",
                               str(self.temp / "results"), "ipv4", "1", "1")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("did not count a dropped unauthorized request", result.stderr)
        self.assertFalse((self.temp / "results").exists())
