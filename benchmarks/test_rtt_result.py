import unittest

from benchmarks.rtt_result import parse_ping


class PingParserTests(unittest.TestCase):
    def test_reports_rtt_percentiles_and_packet_loss(self):
        output = """PING host (192.0.2.1) 56(84) bytes of data.
64 bytes from host: icmp_seq=1 ttl=64 time=1.00 ms
64 bytes from host: icmp_seq=2 ttl=64 time=2.00 ms
64 bytes from host: icmp_seq=3 ttl=64 time=3.00 ms
3 packets transmitted, 3 received, 0% packet loss, time 2002ms
"""
        result = parse_ping(output)
        self.assertEqual(result["probe_count"], 3)
        self.assertEqual(result["loss_percent"], 0)
        self.assertEqual(result["rtt_ms"]["median"], 2)
        self.assertEqual(result["rtt_ms"]["p95"], 3)

    def test_reports_all_loss_without_rtt_summary(self):
        result = parse_ping("1 packets transmitted, 0 received, 100% packet loss, time 0ms")
        self.assertEqual(result["probe_count"], 0)
        self.assertEqual(result["rtt_ms"], None)
        self.assertEqual(result["loss_percent"], 100)

    def test_parses_sub_millisecond_upper_bound(self):
        result = parse_ping("64 bytes from host: icmp_seq=1 time<1 ms\n1 packets transmitted, 1 received, 0% packet loss")
        self.assertEqual(result["probe_count"], 1)
        self.assertEqual(result["upper_bound_samples"], 1)

    def test_rejects_missing_rtt_when_packet_loss_is_not_total(self):
        with self.assertRaises(ValueError):
            parse_ping("2 packets transmitted, 1 received, 50% packet loss")

    def test_rejects_rtt_count_that_disagrees_with_ping_summary(self):
        with self.assertRaises(ValueError):
            parse_ping("64 bytes from host: time=1 ms\n2 packets transmitted, 2 received, 0% packet loss")

    def test_rejects_missing_loss_summary(self):
        with self.assertRaises(ValueError):
            parse_ping("64 bytes from host: time=1.2 ms")

    def test_rejects_truncated_or_missing_probe_counts_when_requested(self):
        for output in ("1 packets transmitted, 0 received, 100% packet loss", "100% packet loss"):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "sent probe count"):
                parse_ping(output, expected_probes=3)

    def test_preserves_raw_rtt_observations(self):
        result = parse_ping(
            "64 bytes from host: icmp_seq=1 time=1.2 ms\n"
            "2 packets transmitted, 1 received, 50% packet loss",
            expected_probes=2,
        )
        self.assertEqual(result["rtt_observations_ms"], [1.2])


if __name__ == "__main__":
    unittest.main()
