import unittest
from parsing.validator import parse_size, parse_timestamp


class ValidatorTests(unittest.TestCase):
    def test_sizes(self):
        for raw, expected in [("1 GB", 10**9), ("30 MB", 30*10**6), ("1.5 MiB", 1572864), ("0", 0)]:
            with self.subTest(raw=raw):
                self.assertEqual(parse_size(raw), expected)
        self.assertEqual(parse_size("5", "MB"), 5000000)

    def test_invalid_sizes(self):
        for raw in ("-1", "NaN", "2 rabbits", "", "0.1 B"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_size(raw)

    def test_timestamps(self):
        self.assertEqual(parse_timestamp("1970-01-01T00:00:00Z"), 0)
        self.assertEqual(parse_timestamp("1970-01-01T04:00:00+04:00"), 0)
        self.assertEqual(parse_timestamp("1970-01-01 00:00:00"), 0)
        self.assertEqual(parse_timestamp("123"), 123)
        with self.assertRaises(ValueError):
            parse_timestamp("broken")
