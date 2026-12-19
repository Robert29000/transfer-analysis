import csv
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.recurrence import find_repeat_patterns

ROOT = Path(__file__).resolve().parents[1]
DAY = 86_400


class RecurrenceTests(unittest.TestCase):
    def test_report_classifies_each_burst(self):
        morning = 8 * 3_600
        rows = [(2 * DAY + morning, "backup", "archive", 1_000_000_000),
                (morning, "backup", "archive", 5_000_000),
                (morning + 600, "backup", "archive", 7_000_000),
                (DAY + morning + 1_800, "backup", "archive", 10_000_000),
                (3 * DAY + 22 * 3_600, "backup", "archive", 10_000_000),
                (morning, "archive", "backup", 5_000_000)]
        with tempfile.TemporaryDirectory() as tmp:
            input_path = Path(tmp) / "input.csv"
            with input_path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(("timestamp", "source", "destination", "size_bytes"))
                writer.writerows(rows)
            result = subprocess.run(["bash", str(ROOT / "analyze.sh"), str(input_path),
                                     "--output-dir", "out", "--types", "sustained"],
                                    cwd=tmp, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Detected incidents: 1", result.stdout)
            self.assertIn("Shown incidents: 0", result.stdout)
            self.assertIn("Repeated activity: 2 routine, 2 suspicious", result.stdout)
            self.assertIn("suspicious (daily) [LARGE_TRANSFER]", result.stdout)
            exported = json.loads((Path(tmp) / "out/incidents.json").read_text(encoding="utf-8"))

        pattern, = exported["repeat_patterns"]
        self.assertEqual((pattern["source"], pattern["destination"]), ("backup", "archive"))
        bursts = pattern["occurrences"]
        self.assertEqual([(burst["cadence"], burst["classification"]) for burst in bursts],
                         [("daily", "routine"), ("daily", "routine"),
                          ("daily", "suspicious"), ("irregular", "suspicious")])
        self.assertEqual((bursts[0]["start_time"], bursts[0]["end_time"], bursts[0]["total_bytes"]),
                         (morning, morning + 600, 12_000_000))
        self.assertEqual(bursts[0]["transfer_count"], 2)
        self.assertEqual(bursts[2]["flag_reasons"], ["LARGE_TRANSFER"])
        self.assertEqual(bursts[3]["flag_reasons"], [])

    def test_weekly_and_midnight_schedules(self):
        records = [dict(id=i, timestamp=timestamp, source=source, destination="B", size_bytes=1)
                   for i, (source, timestamp) in enumerate((("A", 0), ("A", 7 * DAY),
                                                           ("C", DAY - 600), ("C", 2 * DAY + 600),
                                                           ("D", 0)), 1)]
        patterns = find_repeat_patterns(records, [], 600)
        self.assertEqual([(pattern["source"], [burst["cadence"] for burst in pattern["occurrences"]])
                          for pattern in patterns], [("A", ["weekly", "weekly"]), ("C", ["daily", "daily"])])
