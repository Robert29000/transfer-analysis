import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from grouping.config import Config
from app.main import analyze
from app.reporter import read_tsv

ROOT = Path(__file__).resolve().parents[1]


class IntegrationTests(unittest.TestCase):
    def run_example(self, name, valid, invalid, flagged, incidents, config=Config()):
        with tempfile.TemporaryDirectory() as tmp:
            report = analyze(ROOT / "examples" / name, config, output_dir=tmp)
            for message in (f"Valid transfers: {valid}", f"Skipped invalid records: {invalid}", f"Suspicious transfers: {flagged}", f"Detected incidents: {incidents}"):
                self.assertIn(message, report.splitlines())
            suspicious = read_tsv(Path(tmp) / "suspicious.tsv")
            incident_rows = read_tsv(Path(tmp) / "incidents.tsv")
            self.assertEqual(len({r["id"] for r in suspicious}), flagged)
            self.assertEqual(sum(int(r["transfer_count"]) for r in incident_rows), flagged)
            self.assertEqual(sum(int(r["total_bytes"]) for r in incident_rows), sum(int(r["size_bytes"]) for r in suspicious))
            return suspicious, incident_rows

    def test_mixed(self):
        suspicious, incidents = self.run_example("mixed.csv", 10, 4, 4, 2)
        self.assertEqual({int(r["id"]) for r in suspicious}, {3, 4, 5, 6})
        self.assertEqual(int(incidents[0]["total_bytes"]), 165000000)
        self.assertEqual([row["types"] for row in incidents], ["sustained", "single_large"])

    def test_boundaries(self):
        suspicious, incidents = self.run_example("boundaries.csv", 13, 0, 6, 3)
        self.assertEqual({int(r["id"]) for r in suspicious}, {1, 2, 3, 5, 6, 7})
        self.assertEqual(suspicious[0]["reasons"], "LARGE_TRANSFER;REPEATED_TRANSFER")
        self.assertEqual(int(incidents[0]["end_time"]), 600)
        self.assertEqual(incidents[0]["types"], "single_large;sustained")

    def test_normal_and_empty(self):
        self.run_example("normal.csv", 6, 0, 0, 0)
        self.run_example("empty.csv", 0, 0, 0, 0)

    def test_custom(self):
        self.run_example("mixed.csv", 10, 4, 0, 0, Config(large_bytes=2*10**9, min_count=4))
        self.run_example("mixed.csv", 10, 4, 1, 1, Config(window_seconds=60))

    def test_official_sample(self):
        suspicious, incidents = self.run_example("transfers_sample.csv", 410, 1, 45, 5)
        self.assertEqual(sorted(r["reasons"] for r in incidents),
                         ["LARGE_TRANSFER"]*2 + ["REPEATED_TRANSFER"]*2 + ["SPLIT_TRANSFER"])
        self.assertEqual({int(row["id"]) for row in suspicious if row["reasons"] == "SPLIT_TRANSFER"}, set(range(22, 37)))

    def test_cli_errors(self):
        for args in (["missing.csv"], ["examples"], ["examples/mixed.csv", "--window-seconds", "0"]):
            result = subprocess.run([sys.executable, "-m", "app.main", *args], cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Error:", result.stderr)

    def test_external_input_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "input files"
            directory.mkdir()
            path = directory / "office transfers.tsv"
            path.write_bytes((ROOT / "examples/office_transfers.tsv").read_bytes())
            commands = ([sys.executable, "-m", "app.main"], ["bash", str(ROOT / "analyze.sh")])
            env = dict(os.environ, PYTHONPATH=str(ROOT))
            for command in commands:
                for input_path in (path, path.relative_to(tmp)):
                    with self.subTest(command=command, input_path=input_path):
                        # Each run starts with no reported incidents (Task 10 state).
                        result = subprocess.run([*command, str(input_path), "--reset-state"], cwd=tmp, env=env,
                                                capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn(f"Input: {path.resolve()}", result.stdout)
                        self.assertIn("Valid transfers: 4", result.stdout)
                        self.assertIn("Detected incidents: 2", result.stdout)

    def test_type_filter(self):
        for types, shown in ((("single_large",), 1), (("sustained",), 1),
                             (("single_large", "sustained"), 2), (("split",), 0)):
            with self.subTest(types=types), tempfile.TemporaryDirectory() as tmp:
                report = analyze(ROOT / "examples/office_transfers.tsv", Config(incident_types=types),
                                 output_dir=tmp)
                self.assertIn("Detected incidents: 2", report)
                self.assertIn(f"Shown incidents: {shown}", report)
                self.assertEqual(sum(line.startswith("  Types: ") for line in report.splitlines()), shown)
                exported = json.loads((Path(tmp) / "incidents.json").read_text())
                self.assertEqual(exported["metadata"]["detected_incidents"], 2)
                self.assertEqual(exported["metadata"]["shown_incidents"], shown)
                self.assertEqual({kind for row in exported["incidents"] for kind in row["types"]}, set(types) if shown else set())
                if not shown:
                    self.assertIn("No incidents match the selected types.", report)
                self.assertEqual(len(read_tsv(Path(tmp) / "incidents.tsv")), 2)

    def test_type_filter_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            # A fresh state file, so incidents reported by earlier runs are not skipped.
            result = subprocess.run(["bash", str(ROOT / "analyze.sh"), "--summary",
                                     "examples/office_transfers.tsv", "--types", "sustained",
                                     "--state-file", str(Path(tmp) / "seen.json")],
                                    cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Detected incidents: 2", result.stdout)
        self.assertIn("Shown incidents: 1", result.stdout)
        result = subprocess.run([sys.executable, "-m", "app.main", "examples/office_transfers.tsv",
                                 "--types", "unknown"], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid choice", result.stderr)

    def test_wrapper(self):
        result = subprocess.run(["bash", str(ROOT / "analyze.sh"), str(ROOT / "examples/normal.csv")], cwd="/tmp", capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Detected incidents: 0", result.stdout)
