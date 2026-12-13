import unittest
from grouping.config import Config


class ConfigTests(unittest.TestCase):
    def test_defaults(self):
        c = Config()
        self.assertEqual((c.large_bytes, c.repeated_bytes, c.min_count, c.window_seconds), (10**9, 30*10**6, 3, 600))

    def test_custom(self):
        self.assertEqual(Config(large_bytes=5, merge_gap_seconds=0).large_bytes, 5)

    def test_invalid(self):
        for kwargs in ({"window_seconds": 0}, {"min_count": 0}, {"large_bytes": -1}, {"merge_gap_seconds": -1},
                       {"repeated_bytes": 1.5}, {"incident_types": ()}, {"incident_types": ("unknown",)},
                       {"split_part_bytes": 0}, {"split_total_bytes": -1}, {"split_min_count": 0},
                       {"split_window_seconds": 0}, {"split_min_count": 1.5}, {"split_total_bytes": 2**53}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Config(**kwargs)
