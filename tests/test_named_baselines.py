import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from grouping.config import Config
from app.main import analyze
from app.reporter import read_tsv
from baselines.named import check_name, delete_named, describe_names, get_named, load_names, save_named

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def baseline_section(report):
    lines = report.splitlines()
    start = lines.index("BASELINE (observed behavior; context only)")
    return lines[start:lines.index("", start)]


class NamedBaselineTests(unittest.TestCase):
    def test_names(self):
        for name in ("office", "week-3", "Dec_2026.v1", "a"):
            self.assertEqual(check_name(name), name)
        for name in ("", "../x", "a/b", "-dash", "has space", "x" * 65, None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_name(name)

    def test_save_list_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, out = Path(tmp) / "store", Path(tmp) / "out"
            analyze(EXAMPLES / "normal.csv", Config(), output_dir=out, baseline_dir=store, save_baseline_as="normal")
            analyze(EXAMPLES / "mixed.csv", Config(), baseline_dir=store, save_baseline_as="mixed")
            self.assertEqual(sorted(load_names(store)), ["mixed", "normal"])
            entry = get_named(store, "normal")
            self.assertEqual(Path(entry["path"]).read_text(), (out / "baseline.tsv").read_text())
            self.assertIn("Named baselines (2):", describe_names(store))
            delete_named(store, "mixed")
            self.assertEqual(sorted(load_names(store)), ["normal"])
            self.assertFalse((store / "named-mixed.tsv").exists())
            with self.assertRaises(ValueError):
                delete_named(store, "mixed")

    def test_saving_again_replaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "store"
            first = analyze(EXAMPLES / "normal.csv", Config(), baseline_dir=store, save_baseline_as="office")
            second = analyze(EXAMPLES / "mixed.csv", Config(), baseline_dir=store, save_baseline_as="office")
            self.assertNotIn("replaced", first)
            self.assertIn("Baseline saved as 'office' (replaced the older one)", second)
            self.assertTrue(get_named(store, "office")["input"].endswith("mixed.csv"))

    def test_selected_baseline_is_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, normal_out, mixed_out = Path(tmp) / "store", Path(tmp) / "a", Path(tmp) / "b"
            analyze(EXAMPLES / "normal.csv", Config(), output_dir=normal_out, baseline_dir=store,
                    save_baseline_as="normal")
            own = analyze(EXAMPLES / "mixed.csv", Config(), baseline_dir=store)
            chosen = analyze(EXAMPLES / "mixed.csv", Config(), output_dir=mixed_out, baseline_dir=store,
                             use_baseline="normal")
            # The chosen table is used as it is, not built again from mixed.csv.
            self.assertEqual(read_tsv(mixed_out / "baseline.tsv"), read_tsv(normal_out / "baseline.tsv"))
            self.assertNotEqual(baseline_section(own)[2:], baseline_section(chosen)[5:])
            self.assertIn("Baseline used: saved baseline 'normal' (not built from this input)", chosen.splitlines())
            # Detection does not depend on the baseline.
            for line in ("Suspicious transfers: 4", "Detected incidents: 2"):
                self.assertIn(line, own.splitlines())
                self.assertIn(line, chosen.splitlines())

    def test_selected_baseline_is_not_saved_under_this_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "store"
            analyze(EXAMPLES / "normal.csv", Config(), baseline_dir=store, save_baseline_as="normal")
            before = sorted(path.name for path in store.iterdir())
            analyze(EXAMPLES / "mixed.csv", Config(), baseline_dir=store, use_baseline="normal")
            self.assertEqual(sorted(path.name for path in store.iterdir()), before)

    def test_unknown_or_damaged_baseline_stops_the_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "store"
            with self.assertRaisesRegex(ValueError, "none saved yet"):
                analyze(EXAMPLES / "mixed.csv", Config(), baseline_dir=store, use_baseline="missing")
            analyze(EXAMPLES / "normal.csv", Config(), baseline_dir=store, save_baseline_as="normal")
            Path(get_named(store, "normal")["path"]).write_text("not a table\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not a baseline table"):
                analyze(EXAMPLES / "mixed.csv", Config(), baseline_dir=store, use_baseline="normal")
            (store / "names.json").write_text("{broken", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "broken"):
                analyze(EXAMPLES / "mixed.csv", Config(), baseline_dir=store, use_baseline="normal")

    def test_command_line(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT)}

        def run(*args):
            return subprocess.run([sys.executable, "-m", "app.main", *args], cwd=tmp, env=env,
                                  capture_output=True, text=True)

        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("No named baselines", run("--list-baselines").stdout)
            self.assertEqual(run(str(EXAMPLES / "normal.csv"), "--save-baseline", "office",
                                 "--no-save-run").returncode, 0)
            self.assertIn("office: 3 rows", run("--list-baselines").stdout)
            used = run(str(EXAMPLES / "mixed.csv"), "--baseline", "office", "--no-save-run")
            self.assertIn("Baseline used: saved baseline 'office'", used.stdout)
            both = run(str(EXAMPLES / "mixed.csv"), "--baseline", "office", "--save-baseline", "x")
            self.assertNotEqual(both.returncode, 0)
            self.assertEqual(run("--delete-baseline", "office").returncode, 0)
            missing = run(str(EXAMPLES / "mixed.csv"), "--baseline", "office")
            self.assertEqual(missing.returncode, 1)
            self.assertIn("No saved baseline named 'office'", missing.stderr)
            self.assertNotEqual(run().returncode, 0)  # no input file


if __name__ == "__main__":
    unittest.main()
