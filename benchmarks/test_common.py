import json
import math
import tempfile
import unittest
from pathlib import Path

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

    def test_rejects_non_json_metrics_without_changing_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            path.write_text("previous result", encoding="utf-8")
            with self.assertRaises(ValueError):
                write_result(path, {"name": "routing"}, [], {"bad": math.inf})
            self.assertEqual(path.read_text(encoding="utf-8"), "previous result")


if __name__ == "__main__":
    unittest.main()
