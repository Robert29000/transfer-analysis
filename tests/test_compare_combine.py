"""Tests for comparing runs (Task 2) and combining runs (Task 7)."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from app import combine, compare
from app.main import analyze
from grouping.config import Config

ROOT = Path(__file__).resolve().parents[1]


def incident(incident_id, start, end, transfers, source="A", destination="B", level="LOW", score=10,
             reasons=("REPEATED_TRANSFER",)):
    """An incidents.json entry; transfers are (id, timestamp, size) tuples."""
    return {"incident_id": incident_id, "source": source, "destination": destination,
            "start_time": start, "end_time": end, "types": ["sustained"],
            "transfer_count": len(transfers), "total_bytes": sum(size for _, _, size in transfers),
            "severity_level": level, "severity_score": score, "reasons": list(reasons),
            "transfers": [{"id": transfer_id, "timestamp": time, "source": source,
                           "destination": destination, "size_bytes": size}
                          for transfer_id, time, size in transfers]}


class CompareUnitTests(unittest.TestCase):
    def test_new_resolved_recurring(self):
        old = [incident(1, 0, 100, [(1, 0, 10), (2, 100, 10)]),
               incident(2, 500, 500, [(3, 500, 99)], "C", "D")]
        new = [incident(1, 50, 200, [(1, 100, 10), (2, 200, 10)]),
               incident(2, 0, 100, [(5, 0, 10)], "B", "A")]
        added, resolved, recurring = compare.compare_incidents(old, new)
        # Same pair and overlapping time recurs; the reversed direction is new.
        self.assertEqual([(row["source"], row["destination"]) for row in added], [("B", "A")])
        self.assertEqual([(row["source"], row["destination"]) for row in resolved], [("C", "D")])
        self.assertEqual([(row["incident_id"], [item["incident_id"] for item in previous])
                          for row, previous in recurring], [(1, [1])])

    def test_changes(self):
        old = incident(1, 0, 100, [(1, 0, 10), (2, 100, 10)])
        self.assertEqual(compare.describe_changes(old, [old]), "unchanged")
        grown = incident(1, 0, 200, [(1, 0, 10), (2, 100, 10), (3, 200, 10)], level="HIGH",
                         reasons=("REPEATED_TRANSFER", "LARGE_TRANSFER"))
        self.assertEqual(compare.describe_changes(grown, [old]),
                         "+1 transfers; +10.00 B; severity LOW -> HIGH; new reasons LARGE_TRANSFER")


class CombineUnitTests(unittest.TestCase):
    def test_chained_incidents_become_one(self):
        # Two separate incidents of run 1 are joined by one longer incident of run 2.
        first = ("run1", {}, [incident(1, 0, 10, [(1, 0, 10)]), incident(2, 100, 110, [(2, 100, 20)]),
                              incident(3, 0, 10, [(3, 0, 5)], "C", "D")])
        second = ("run2", {}, [incident(1, 0, 110, [(7, 0, 10), (8, 100, 20), (9, 110, 30)],
                                        level="HIGH", score=70)])
        combined = combine.combine_runs([first, second])
        self.assertEqual(len(combined), 2)
        joined = next(row for row in combined if row["source"] == "A")
        # The same transfers with other row ids are counted once.
        self.assertEqual((joined["start_time"], joined["end_time"]), (0, 110))
        self.assertEqual((joined["transfer_count"], joined["total_bytes"]), (3, 60))
        self.assertEqual((joined["severity_level"], joined["severity_score"]), ("HIGH", 70))
        self.assertEqual(sorted((item["run"], item["incident_id"]) for item in joined["found_in"]),
                         [("run1", 1), ("run1", 2), ("run2", 1)])
        self.assertEqual([row["incident_id"] for row in combined], [1, 2])

    def test_identical_transfers_in_one_run_are_kept(self):
        # Three real transfers with the same time, endpoints and size; run 2 has one more.
        first = ("run1", {}, [incident(1, 0, 0, [(1, 0, 50), (2, 0, 50), (3, 0, 50)])])
        second = ("run2", {}, [incident(1, 0, 0, [(5, 0, 50), (6, 0, 50), (7, 0, 50), (8, 0, 50)])])
        for runs, expected in (([first, first], (3, 150)), ([first, second], (4, 200)),
                               ([second, first], (4, 200))):
            joined, = combine.combine_runs(runs)
            self.assertEqual((joined["transfer_count"], joined["total_bytes"]), expected)
            self.assertEqual(len(joined["transfers"]), expected[0])


class CompareCombineScenarioTests(unittest.TestCase):
    """examples/mixed_changed.csv is mixed.csv with C -> D made small and two rows added."""

    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.addClassCleanup(os.chdir, os.getcwd())
        os.chdir(temporary.name)
        cls.tmp = Path(temporary.name)
        for name in ("mixed.csv", "mixed_changed.csv"):
            analyze(ROOT / "examples" / name, Config(), output_dir=cls.tmp / name)

    def run_main(self, module, *args):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = module.main([str(arg) for arg in args])
        return code, output.getvalue(), errors.getvalue()

    def test_compare(self):
        code, output, _ = self.run_main(compare, self.tmp / "mixed.csv",
                                        self.tmp / "mixed_changed.csv" / "incidents.json")
        self.assertEqual(code, 0)
        for line in ("New incidents: 1", "Resolved incidents: 1", "Recurring incidents: 1",
                     "      changes: +1 transfers; +70.00 MB"):
            self.assertIn(line, output.splitlines())
        self.assertIn("+ incident 2: E -> F", output)
        self.assertIn("- incident 2: C -> D", output)

    def test_combine(self):
        path = self.tmp / "combined.json"
        code, output, _ = self.run_main(combine, self.tmp / "mixed.csv", self.tmp / "mixed_changed.csv",
                                        "--json", path)
        self.assertEqual(code, 0)
        for line in ("Incidents in all runs: 4", "Combined incidents: 3", "Duplicates removed: 1"):
            self.assertIn(line, output.splitlines())
        incidents = json.loads(path.read_text(encoding="utf-8"))["incidents"]
        joined = next(row for row in incidents if row["source"] == "A")
        self.assertEqual((joined["transfer_count"], joined["total_bytes"], len(joined["found_in"])),
                         (4, 235000000, 2))

    def test_errors(self):
        self.assertEqual(self.run_main(compare, "missing-run", self.tmp / "mixed.csv")[0], 1)
        output = self.tmp / "mixed.csv" / "incidents.json"
        code, _, errors = self.run_main(combine, self.tmp / "mixed.csv", self.tmp / "mixed_changed.csv",
                                        "--json", output)
        self.assertEqual(code, 1)
        self.assertIn("would overwrite an input", errors)
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            combine.main([str(self.tmp / "mixed.csv")])


if __name__ == "__main__":
    unittest.main()
