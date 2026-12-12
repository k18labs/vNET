import subprocess
import sys
import unittest
from pathlib import Path


class TopologyValidationTests(unittest.TestCase):
    def validate(self, scenario="wireguard_overlay", family="ipv6", mtu="1420",
                 payload="1320", flows="1"):
        return subprocess.run(
            [sys.executable, "-B", "-m", "benchmarks.topology_result", scenario, family,
             mtu, payload, flows, "1", "1", "3", "1"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_rejected(self, field, **overrides):
        result = self.validate(**overrides)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(field, result.stderr)

    def test_accepts_supported_scenarios_and_families(self):
        for scenario, family in (
            ("wireguard_overlay", "ipv4"),
            ("wireguard_overlay", "ipv6"),
            ("gateway_ipv4_nat", "ipv4"),
            ("gateway_default_deny_filtering", "ipv4"),
            ("gateway_default_deny_filtering", "ipv6"),
        ):
            with self.subTest(scenario=scenario, family=family):
                result = self.validate(scenario=scenario, family=family)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_invalid_family_and_ipv6_nat(self):
        self.assert_rejected("family", family="both")
        self.assert_rejected("family", scenario="gateway_ipv4_nat")

    def test_rejects_mtu_incompatible_with_ipv6_or_wireguard_underlay(self):
        self.assert_rejected("MTU", mtu="1279")
        self.assert_rejected("MTU", mtu="1421")

    def test_rejects_mtu_with_leading_zeroes(self):
        self.assert_rejected("MTU", mtu="01420")

    def test_rejects_udp_payload_that_cannot_fit_declared_mtu(self):
        self.assert_rejected("payload", payload="1373")

    def test_rejects_invalid_flow_counts(self):
        for flows in ("0", "129", "1.5", "1_0"):
            with self.subTest(flows=flows):
                self.assert_rejected("flows", flows=flows)

    def test_rejects_unrecognized_scenario_label(self):
        self.assert_rejected("scenario", scenario="linux_baseline")
