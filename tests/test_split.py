import csv
import json
import random
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.main import analyze
from app.reporter import read_tsv
from grouping.config import Config

ROOT = Path(__file__).resolve().parents[1]


class SplitTests(unittest.TestCase):
    def analyze_rows(self, rows, config=Config()):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.csv"
            with path.open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(("timestamp", "source", "destination", "size_bytes"))
                writer.writerows(rows)
            report = analyze(path, config, output_dir=Path(tmp) / "out")
            return (read_tsv(Path(tmp) / "out/suspicious.tsv"),
                    read_tsv(Path(tmp) / "out/incidents.tsv"), report,
                    json.loads((Path(tmp) / "out/incidents.json").read_text()))

    def test_thresholds(self):
        cases = [
            ([6_000_000] * 10, list(range(0, 270, 30)) + [300], 10),
            ([6_000_000] * 10, list(range(0, 270, 30)) + [301], 0),
            ([6_000_000] * 9, list(range(9)), 0),
            ([5_000_000] * 10, list(range(10)), 0),
            ([5_000_000] * 9 + [5_000_001], list(range(10)), 10),
            ([6_000_000] * 9 + [30_000_000], list(range(10)), 0),
            ([3_000_000] * 9 + [29_999_999], list(range(10)), 10),
            ([6_000_000] * 9 + [0], list(range(10)), 0),
        ]
        for sizes, times, expected in cases:
            with self.subTest(sizes=sizes, times=times):
                rows = [(time, "A", "B", size) for time, size in zip(times, sizes)]
                suspicious, incidents, _, _ = self.analyze_rows(rows)
                self.assertEqual(len(suspicious), expected)
                if expected:
                    self.assertEqual(len(incidents), 1)
                    self.assertEqual(incidents[0]["types"], "split")
                    self.assertEqual(int(incidents[0]["total_bytes"]), sum(sizes))
                    self.assertEqual({row["reasons"] for row in suspicious}, {"SPLIT_TRANSFER"})

    def test_pairs_stay_separate(self):
        rows = [(time, src, dst, 6_000_000) for src, dst in (("A", "B"), ("B", "A"), ("A", "C"))
                for time in range(5)]
        suspicious, incidents, _, _ = self.analyze_rows(rows)
        self.assertEqual(suspicious, [])
        self.assertEqual(incidents, [])

    def test_overlapping_sliding_windows(self):
        times = [0, *range(250, 581, 30), 1000]
        rows = [(time, "A", "B", 6_000_000) for time in reversed(times)]
        suspicious, incidents, _, _ = self.analyze_rows(rows)
        self.assertEqual({int(row["id"]) for row in suspicious}, set(range(2, 14)))
        self.assertEqual(len(suspicious), 12)
        self.assertEqual(len(incidents), 1)
        self.assertEqual((incidents[0]["start_time"], incidents[0]["end_time"]), ("250", "580"))
        self.assertEqual(int(incidents[0]["total_bytes"]), 72_000_000)

    def test_combined_types(self):
        rows = [(time, "A", "B", 6_000_000) for time in range(0, 300, 30)]
        rows += [(300, "A", "B", 1_000_000_000)]
        rows += [(time, "A", "B", 31_000_000) for time in range(301, 304)]
        suspicious, incidents, report, exported = self.analyze_rows(rows, Config(incident_types=("split",)))
        self.assertEqual(len(suspicious), 14)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["types"], "single_large;sustained;split")
        self.assertEqual(int(incidents[0]["total_bytes"]), 1_153_000_000)
        self.assertEqual(exported["incidents"][0]["types"], ["single_large", "sustained", "split"])
        self.assertIn("Shown incidents: 1", report)
        self.assertIn("Reason: At least 10 positive parts", report)

    def test_custom_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            # A fresh state file, so incidents reported by earlier runs are not skipped.
            result = subprocess.run(["bash", str(ROOT / "analyze.sh"), "--summary",
                                     "examples/split_transfers.csv", "--types", "split",
                                     "--window-seconds", "1", "--split-part-bytes", "7000000",
                                     "--split-total-bytes", "10000000", "--split-min-count", "3",
                                     "--split-window-seconds", "60", "--state-file", str(Path(tmp) / "seen.json")],
                                    cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Suspicious transfers: 9", result.stdout)
        self.assertIn("Detected incidents: 1", result.stdout)
        self.assertIn("Shown incidents: 1", result.stdout)

    def test_output_does_not_overwrite_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "split_windows.tsv"
            original = (ROOT / "examples/office_transfers.tsv").read_bytes()
            path.write_bytes(original)
            with self.assertRaisesRegex(ValueError, "overwrite the input"):
                analyze(path, Config(), output_dir=tmp)
            self.assertEqual(path.read_bytes(), original)

    def test_against_all_forward_windows(self):
        rng = random.Random(42)
        pairs = (("A", "B"), ("B", "A"), ("A", "C"))
        rows = [(rng.randrange(60), *rng.choice(pairs), rng.choice((0, 3, 7, 10, 15))) for _ in range(100)]
        config = Config(split_part_bytes=10, split_total_bytes=15, split_min_count=3, split_window_seconds=5)
        expected = set()
        for start, src, dst, _ in rows:
            members = [(i, size) for i, (time, source, destination, size) in enumerate(rows, 1)
                       if (source, destination) == (src, dst) and start <= time <= start + 5 and 0 < size < 10]
            if len(members) >= 3 and sum(size for _, size in members) > 15:
                expected.update(i for i, _ in members)
        self.assertTrue(expected)
        self.assertLess(len(expected), len(rows))
        suspicious, _, _, _ = self.analyze_rows(rows, config)
        self.assertEqual({int(row["id"]) for row in suspicious}, expected)
