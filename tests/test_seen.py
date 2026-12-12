import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from grouping.config import Config
from app.main import analyze
from rerun.seen import compare, load_seen, NEW, UPDATED, SKIPPED

ROOT = Path(__file__).resolve().parents[1]


def incident(id, start, end, count, total, reasons="REPEATED_TRANSFER", source="A", destination="B"):
    return {"incident_id": str(id), "source": source, "destination": destination, "start_time": str(start),
            "end_time": str(end), "transfer_count": str(count), "total_bytes": str(total), "reasons": reasons}


def statuses(results):
    return [status for _, status, _ in results]


class CompareTests(unittest.TestCase):
    def test_first_run(self):
        results, seen = compare([incident(1, 0, 100, 3, 300)], [])
        self.assertEqual(statuses(results), [NEW])
        self.assertEqual(len(seen), 1)

    def test_same_incident_is_skipped(self):
        _, seen = compare([incident(1, 0, 100, 3, 300)], [])
        results, again = compare([incident(7, 0, 100, 3, 300)], seen)
        self.assertEqual(statuses(results), [SKIPPED])
        self.assertEqual(again, seen)

    def test_new_evidence(self):
        _, seen = compare([incident(1, 0, 100, 3, 300)], [])
        for row in (incident(1, 0, 160, 4, 400), incident(1, 0, 100, 3, 999),
                    incident(1, 0, 100, 3, 300, "REPEATED_TRANSFER;LARGE_TRANSFER")):
            with self.subTest(row=row):
                self.assertEqual(statuses(compare([row], seen)[0]), [UPDATED])

    def test_other_pair_or_time_is_new(self):
        _, seen = compare([incident(1, 0, 100, 3, 300)], [])
        rows = [incident(1, 0, 100, 3, 300, source="B", destination="A"), incident(2, 5000, 5100, 3, 300)]
        self.assertEqual(statuses(compare(rows, seen)[0]), [NEW, NEW])

    def test_old_incidents_stay_saved(self):
        _, seen = compare([incident(1, 0, 100, 3, 300)], [])
        _, again = compare([incident(1, 5000, 5100, 3, 300)], seen)
        self.assertEqual(len(again), 2)

    def test_broken_state_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "seen.json"
            self.assertEqual(load_seen(path), [])
            path.write_text("{broken", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_seen(path)


class RerunTests(unittest.TestCase):
    def test_rerun_with_added_rows(self):
        """The test from the task: run, add rows to a copy of the file, run again."""
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "seen.json"
            copy = Path(tmp) / "copy.csv"
            shutil.copyfile(ROOT / "examples" / "mixed.csv", copy)

            first = analyze(copy, Config(), state_file=state)
            self.assertIn("New incidents: 2", first)
            second = analyze(copy, Config(), state_file=state)
            self.assertIn("Already reported (skipped): 2", second)
            self.assertIn("No suspicious activity satisfied the configured rules.", second)

            # One more big A -> B transfer inside the old incident, one new C -> D incident later.
            with open(copy, "a", encoding="utf-8") as stream:
                stream.write("2026-12-03T10:09:00Z,A,B,70 MB\n2026-12-03T12:00:00Z,C,D,2 GB\n")
            third = analyze(copy, Config(), state_file=state)
            self.assertIn("New incidents: 1", third)
            self.assertIn("Updated incidents: 1", third)
            self.assertIn("Already reported (skipped): 1", third)
            self.assertIn("UPDATED incident 1: A -> B (+1 transfers since the last report)", third)
            self.assertEqual(len(json.loads(state.read_text())["incidents"]), 3)

    def test_cli_reset_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            command = [sys.executable, "-m", "app.main", str(ROOT / "examples" / "mixed.csv"), "--state-file", str(Path(tmp) / "s.json")]
            for args, expected in (([], "New incidents: 2"), ([], "Already reported (skipped): 2"), (["--reset-state"], "New incidents: 2")):
                result = subprocess.run(command + args, cwd=tmp, env={**os.environ, "PYTHONPATH": str(ROOT)}, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)
