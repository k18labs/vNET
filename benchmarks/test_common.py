import json
import math
import os
import stat
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import call, patch

from benchmarks import common
from benchmarks.common import host_metadata, summarize, write_result


class SummaryTests(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        result = summarize([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertEqual(result["median"], 5.5)
        self.assertEqual(result["p95"], 10)

    def test_rejects_empty_samples(self):
        with self.assertRaises(ValueError):
            summarize([])

    def test_rejects_non_finite_samples(self):
        with self.assertRaises(ValueError):
            summarize([1.0, math.nan])


class ResultTests(unittest.TestCase):
    @patch("benchmarks.common.shutil.which", return_value="/usr/sbin/ip")
    @patch(
        "benchmarks.common.subprocess.run",
        side_effect=[
            CompletedProcess(["ip", "--version"], 255, "", "Option --version is unknown"),
            CompletedProcess(["ip", "-V"], 0, "ip utility, iproute2-6.15.0", ""),
        ],
    )
    def test_tool_version_skips_error_text_and_uses_successful_fallback(
        self, run, _which
    ):
        self.assertEqual(common._tool_version("ip"), "ip utility, iproute2-6.15.0")
        self.assertEqual(
            [entry.args[0] for entry in run.call_args_list],
            [["/usr/sbin/ip", "--version"], ["/usr/sbin/ip", "-V"]],
        )

    def test_host_metadata_has_schema_and_platform_fields(self):
        metadata = host_metadata()
        self.assertEqual(metadata["schema_version"], 1)
        for key in ("timestamp_utc", "os", "kernel", "cpu", "virtualization", "tools"):
            self.assertIn(key, metadata)
        self.assertIn(metadata["virtualization"]["status"], ("unknown", "virtualized"))
        self.assertFalse(metadata["virtualization"]["native_hardware_confirmed"])

    def test_writes_versioned_json_result(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            write_result(path, {"name": "routing"}, [{"mbps": 10}], {"count": 1})
            payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["scenario"]["name"], "routing")
        self.assertEqual(payload["samples"][0]["mbps"], 10)
        self.assertEqual(payload["summary"]["count"], 1)

    @unittest.skipUnless(os.name == "posix", "requires POSIX file modes")
    def test_new_result_uses_the_original_output_mode_under_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            previous_mask = os.umask(0o027)
            try:
                write_result(path, {"name": "routing"}, [], {})
            finally:
                os.umask(previous_mask)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

    @unittest.skipUnless(os.name == "posix", "requires POSIX file modes")
    def test_replacing_a_private_result_preserves_its_mode_and_cleans_staging_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            write_result(path, {"name": "previous"}, [], {})
            path.chmod(0o600)
            previous_mask = os.umask(0o022)
            try:
                write_result(path, {"name": "replacement"}, [], {})
            finally:
                os.umask(previous_mask)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["scenario"]["name"],
                             "replacement")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(list(path.parent.iterdir()), [path])

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0,
                         "requires root to assign a different owner and group")
    def test_privileged_write_preserves_existing_owner_and_group(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            write_result(path, {"name": "previous"}, [], {})
            os.chown(path, 65534, 65534)
            write_result(path, {"name": "replacement"}, [], {})
            result = path.stat()
            self.assertEqual((result.st_uid, result.st_gid), (65534, 65534))
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_rejects_non_json_metrics_without_changing_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            path.write_text("previous result", encoding="utf-8")
            with self.assertRaises(ValueError):
                write_result(path, {"name": "routing"}, [], {"bad": math.inf})
            self.assertEqual(path.read_text(encoding="utf-8"), "previous result")

    def test_preserves_previous_result_and_cleans_staging_file_on_interruption(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            previous = '{"schema_version": 1, "scenario": "previous"}'
            path.write_text(previous, encoding="utf-8")
            with patch("os.fsync", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                write_result(path, {"name": "replacement"}, [], {})
            self.assertEqual(path.read_text(encoding="utf-8"), previous)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_preserves_previous_result_and_cleans_staging_file_on_replace_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            previous = '{"schema_version": 1, "scenario": "previous"}'
            path.write_text(previous, encoding="utf-8")
            with patch("os.replace", side_effect=OSError("replace failed")), self.assertRaises(OSError):
                write_result(path, {"name": "replacement"}, [], {})
            self.assertEqual(path.read_text(encoding="utf-8"), previous)
            self.assertEqual(list(path.parent.iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
