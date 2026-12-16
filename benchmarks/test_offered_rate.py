import unittest

from benchmarks.offered_rate import validate_offered_rate


class OfferedRateTests(unittest.TestCase):
    def test_accepts_iperf_integer_rates_and_default(self):
        for value in ("10G", "1G", "400M", "250K", "10"):
            with self.subTest(value=value):
                self.assertEqual(validate_offered_rate(value), value)

    def test_rejects_zero_malformed_or_excessive_rates(self):
        for value in ("0", "0M", "01G", "1.5G", "1T", " 400M", "1001G"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_offered_rate(value)


if __name__ == "__main__":
    unittest.main()
