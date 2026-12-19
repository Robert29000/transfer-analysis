"""Scenario tests on the stored sample inputs (Task 9).

Each sample runs once through the whole pipeline. The tests then check what the
other tests do not: the baseline values and time range, windowing and grouping on the
410-row sample, and the severity scores. Detection and incident counts are checked in
test_integration.py; the single steps have unit tests in test_window.py,
test_baseline.sh, test_detector.sh, test_incidents.sh and test_severity.py.
"""
from collections import defaultdict
import json
import os
from pathlib import Path
import tempfile
import unittest

from app.main import analyze
from app.reporter import read_tsv
from grouping.config import Config

ROOT = Path(__file__).resolve().parents[1]
# examples/mixed.csv starts at 2026-12-03T10:00:00Z.
MIXED_START = 1796292000


class SampleScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        # Run in an empty folder, so no saved baseline from another run is reused.
        cls.addClassCleanup(os.chdir, os.getcwd())
        os.chdir(temporary.name)
        cls.out = {}
        for name, config in (("mixed.csv", Config()), ("transfers_sample.csv", Config()),
                             ("range", Config(start_time=MIXED_START, end_time=MIXED_START + 600))):
            out = Path(temporary.name) / name
            analyze(ROOT / "examples" / ("mixed.csv" if name == "range" else name), config, output_dir=out)
            cls.out[name] = out

    def rows(self, name, file):
        return read_tsv(self.out[name] / file)

    def baseline(self, name):
        return {(row["scope"], row["source"], row["destination"]): row for row in self.rows(name, "baseline.tsv")}

    def test_baseline_values(self):
        baseline = self.baseline("mixed.csv")
        # The 10 valid sizes in MB: 5 8 45 65 55 1200 10 7 4 6; median (8 + 10) / 2.
        overall = baseline["ALL", "-", "-"]
        self.assertEqual((overall["transfer_count"], overall["total_bytes"], overall["median_bytes"],
                          overall["min_bytes"], overall["max_bytes"]),
                         ("10", "1405000000", "9000000.00", "4000000", "1200000000"))
        pair = baseline["PAIR", "A", "B"]
        self.assertEqual((pair["transfer_count"], pair["total_bytes"]), ("7", "188000000"))

    def test_baseline_time_range(self):
        baseline = self.baseline("range")
        # 10:00-10:10 holds the first five A -> B transfers and C -> D at exactly 10:10 (inclusive).
        self.assertEqual(baseline["ALL", "-", "-"]["transfer_count"], "6")
        self.assertEqual(baseline["PAIR", "A", "B"]["total_bytes"], "178000000")
        self.assertNotIn(("PAIR", "A", "C"), baseline)
        # The time range changes only the baseline, not the detection.
        self.assertEqual(self.rows("range", "incidents.tsv"), self.rows("mixed.csv", "incidents.tsv"))

    def test_windows_on_sample(self):
        transfers = {row["id"]: row for row in self.rows("transfers_sample.csv", "transfers.tsv")}
        windows = defaultdict(list)
        for row in self.rows("transfers_sample.csv", "windows.tsv"):
            windows[row["window_id"]].append(transfers[row["transfer_id"]])
        for members in windows.values():
            self.assertEqual(len({(row["source"], row["destination"]) for row in members}), 1)
            times = [int(row["timestamp"]) for row in members]
            self.assertLessEqual(max(times) - min(times), Config().window_seconds)
        self.assertEqual({row["id"] for members in windows.values() for row in members}, set(transfers))

    def test_grouping_on_sample(self):
        suspicious = {row["id"]: row for row in self.rows("transfers_sample.csv", "suspicious.tsv")}
        incidents = self.rows("transfers_sample.csv", "incidents.tsv")
        ids = [transfer_id for row in incidents for transfer_id in row["transfer_ids"].split(",")]
        # Every flagged transfer is in exactly one incident of its own pair and time range.
        self.assertEqual(sorted(ids), sorted(suspicious))
        by_pair = defaultdict(list)
        for row in incidents:
            for transfer_id in row["transfer_ids"].split(","):
                transfer = suspicious[transfer_id]
                self.assertEqual((transfer["source"], transfer["destination"]), (row["source"], row["destination"]))
                self.assertTrue(int(row["start_time"]) <= int(transfer["timestamp"]) <= int(row["end_time"]))
            by_pair[row["source"], row["destination"]].append((int(row["start_time"]), int(row["end_time"])))
        # Incidents of the same pair are further apart than the merge gap.
        self.assertTrue(any(len(ranges) > 1 for ranges in by_pair.values()))
        for ranges in by_pair.values():
            ranges.sort()
            for (_, end), (start, _) in zip(ranges, ranges[1:]):
                self.assertGreater(start - end, Config().merge_gap_seconds)

    def test_scoring_on_samples(self):
        def scores(name):
            exported = json.loads((self.out[name] / "incidents.json").read_text(encoding="utf-8"))
            return [(row["severity_level"], row["severity_score"]) for row in exported["incidents"]]

        self.assertEqual(scores("mixed.csv"), [("LOW", 19), ("MEDIUM", 38)])
        # The 16-transfer burst scores highest; its pair has a second incident.
        self.assertEqual(scores("transfers_sample.csv"),
                         [("MEDIUM", 38), ("HIGH", 68), ("MEDIUM", 62), ("MEDIUM", 38), ("MEDIUM", 34)])


if __name__ == "__main__":
    unittest.main()
