import json
import unittest

from benchmarks.iperf_result import parse_iperf3


class IperfParserTests(unittest.TestCase):
    def test_parses_tcp_receiver_throughput_and_retransmits(self):
        result = parse_iperf3(json.dumps({
            "start": {"test_start": {"protocol": "TCP", "num_streams": 1}},
            "end": {"sum_received": {"bits_per_second": 80_000_000, "bytes": 10_000_000,
                                        "seconds": 1, "retransmits": 2}},
        }))
        self.assertEqual(result["protocol"], "TCP")
        self.assertEqual(result["throughput_mbps"], 80)
        self.assertEqual(result["retransmits"], 2)
        self.assertEqual(result["packets_per_second"], None)

    def test_parses_udp_packet_rate_and_loss(self):
        result = parse_iperf3(json.dumps({
            "start": {"test_start": {"protocol": "UDP", "num_streams": 1}},
            "end": {"sum": {"bits_per_second": 8_000_000, "seconds": 2,
                              "packets": 100, "lost_packets": 3, "jitter_ms": 0.7}},
        }))
        self.assertEqual(result["packets_per_second"], 48.5)
        self.assertEqual(result.get("offered_packets_per_second"), 50)
        self.assertEqual(result["lost_packets"], 3)
        self.assertAlmostEqual(result["loss_percent"], 3)

    def test_uses_iperf_sender_packet_count_for_offered_rate_when_present(self):
        result = parse_iperf3(json.dumps({
            "start": {"test_start": {"protocol": "UDP", "num_streams": 1}},
            "end": {
                "sum_sent": {"seconds": 2, "packets": 200},
                "sum_received": {"seconds": 3, "bits_per_second": 100,
                                 "packets": 180, "lost_packets": 30},
            },
        }))
        self.assertEqual(result["packets_per_second"], 50)
        self.assertEqual(result.get("offered_packets_per_second"), 100)

    def test_does_not_report_offered_rate_from_receive_only_output(self):
        result = parse_iperf3(json.dumps({
            "start": {"test_start": {"protocol": "UDP", "num_streams": 1}},
            "end": {"sum_received": {"seconds": 3, "bits_per_second": 100,
                                     "packets": 180, "lost_packets": 30}},
        }))
        self.assertEqual(result["packets_per_second"], 50)
        self.assertIsNone(result["offered_packets_per_second"])

    def test_uses_legacy_combined_count_when_separate_sender_summary_is_missing(self):
        for optional_sender in ({}, {"sum_sent": None}):
            with self.subTest(optional_sender=optional_sender):
                result = parse_iperf3(json.dumps({
                    "start": {"test_start": {"protocol": "UDP", "num_streams": 1}},
                    "end": {
                        "sum": {"seconds": 2, "packets": 200},
                        "sum_received": {"seconds": 3, "bits_per_second": 100,
                                         "packets": 180, "lost_packets": 30},
                        **optional_sender,
                    },
                }))
                self.assertEqual(result["packets_per_second"], 50)
                self.assertEqual(result["offered_packets_per_second"], 100)

    def test_marks_delivered_rate_unavailable_when_loss_count_is_missing(self):
        result = parse_iperf3(json.dumps({
            "start": {"test_start": {"protocol": "UDP", "num_streams": 1}},
            "end": {"sum": {"bits_per_second": 8_000_000, "seconds": 2, "packets": 100}},
        }))
        self.assertIsNone(result["packets_per_second"])
        self.assertEqual(result["packets_per_second_status"], "unavailable_from_iperf3_summary")
        self.assertEqual(result.get("offered_packets_per_second"), 50)

    def test_rejects_missing_result(self):
        with self.assertRaises(ValueError):
            parse_iperf3("{}")

    def test_rejects_invalid_json(self):
        with self.assertRaises(ValueError):
            parse_iperf3("not json")

    def test_rejects_negative_loss_counts(self):
        with self.assertRaises(ValueError):
            parse_iperf3(json.dumps({
                "start": {"test_start": {"protocol": "UDP", "num_streams": 1}},
                "end": {"sum": {"bits_per_second": 1, "seconds": 1,
                                  "packets": 10, "lost_packets": -1}},
            }))

    def test_rejects_inconsistent_loss_count(self):
        with self.assertRaises(ValueError):
            parse_iperf3(json.dumps({
                "start": {"test_start": {"protocol": "UDP", "num_streams": 1}},
                "end": {"sum": {"bits_per_second": 1, "seconds": 1,
                                  "packets": 10, "lost_packets": 11}},
            }))

    def test_includes_stream_metrics_when_available(self):
        result = parse_iperf3(json.dumps({
            "start": {"test_start": {"protocol": "TCP", "num_streams": 1}},
            "end": {"sum_received": {"bits_per_second": 100, "seconds": 1},
                    "cpu_utilization_percent": {"host_total": 12.5, "remote_total": 8.0},
                    "streams": [{"sender": {"bits_per_second": 90},
                                 "receiver": {"bits_per_second": 100}}]},
        }))
        self.assertEqual(result["streams"][0]["receiver_throughput_mbps"], 0.0001)
        self.assertEqual(result["cpu_utilization_percent"]["host_total"], 12.5)


if __name__ == "__main__":
    unittest.main()
