import unittest
from collections import defaultdict
from grouping.window import group_transfers, create_windows


def record(i, t, src="A", dst="B"):
    return dict(id=i, timestamp=t, source=src, destination=dst, size_bytes=31000000)


class WindowTests(unittest.TestCase):
    def test_direction_and_boundary(self):
        data = [record(4, 601), record(2, 300), record(1, 0), record(3, 600), record(5, 0, "B", "A")]
        groups = group_transfers(data)
        self.assertEqual([r["id"] for r in groups["A", "B"]], [1, 2, 3, 4])
        windows = defaultdict(set)
        for w, i in create_windows(data):
            windows[w].add(i)
        self.assertIn({1, 2, 3}, windows.values())
        self.assertIn({2, 3, 4}, windows.values())
        self.assertIn({5}, windows.values())

    def test_empty_and_custom(self):
        self.assertEqual(list(create_windows([])), [])
        self.assertEqual(len(set(w for w, _ in create_windows([record(1, 0), record(2, 61)], 60))), 2)

    def test_equal_timestamps(self):
        windows = list(create_windows([record(1, 0), record(2, 0), record(3, 0)]))
        self.assertEqual(len(windows), 3)
        self.assertEqual(len(set(w for w, _ in windows)), 1)
