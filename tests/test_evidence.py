import csv
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = Path("bundles/run evidence.json")


def run_analysis(directory, input_path, *args, bundle=BUNDLE):
    return subprocess.run(["bash", str(ROOT / "analyze.sh"), "--summary", str(input_path),
                           "--evidence-bundle", str(bundle), *args],
                          cwd=directory, capture_output=True, text=True)


class EvidenceTests(unittest.TestCase):
    def test_saves_complete_detector_windows(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.csv"
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(("timestamp", "source", "destination", "size_mb"))
                writer.writerows([(0, "A", "B", 31), (50, "A", "B", 30), (100, "A", "B", 32),
                                  (600, "A", "B", 33), (601, "A", "B", 34), (0, "B", "A", 20),
                                  (60, "B", "A", 20), (100, "B", "A", 30), (200, "B", "A", 0),
                                  (300, "B", "A", 20), (301, "B", "A", 6), (0, "C", "D", 1000),
                                  (200, "Z", "W", 1)])
            result = run_analysis(tmp, path, "--output-dir", "out", "--merge-gap-seconds", "0",
                                  "--split-min-count", "3", "--types", "single_large")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Detected incidents: 8", result.stdout)
            self.assertIn("Shown incidents: 1", result.stdout)
            bundle = json.loads((Path(tmp) / BUNDLE).read_text(encoding="utf-8"))
            report = json.loads((Path(tmp) / "out/incidents.json").read_text(encoding="utf-8"))

        self.assertEqual(len(report["incidents"]), 1)
        self.assertEqual(bundle["config"]["split_min_count"], 3)
        windows = bundle["windows"]
        self.assertEqual({(window["reason"], tuple(window["transfer_ids"])): window["total_bytes"]
                          for window in windows.values()},
                         {("REPEATED_TRANSFER", (1, 3, 4)): 96_000_000,
                          ("REPEATED_TRANSFER", (3, 4, 5)): 99_000_000,
                          ("SPLIT_TRANSFER", (6, 7, 10)): 60_000_000})
        self.assertEqual(set(bundle["transfers"]), {"1", "3", "4", "5", "6", "7", "10", "12"})
        self.assertEqual(bundle["transfers"]["12"]["reasons"], ["LARGE_TRANSFER"])
        self.assertEqual(bundle["transfers"]["12"]["size_bytes"], 1_000_000_000)
        self.assertEqual(len(bundle["incidents"]), 8)
        for incident in bundle["incidents"]:
            record_id, = incident["transfer_ids"]
            expected = {key for key, window in windows.items() if record_id in window["transfer_ids"]}
            self.assertEqual(set(incident["window_ids"]), expected)

    def test_applies_lists_and_keeps_previously_reported_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            lists = Path(tmp) / "lists.json"
            lists.write_text(json.dumps({"allowlist": {"directions": ["server -> archive"]},
                                         "blocklist": {"endpoints": ["backup"],
                                                       "directions": ["workstation -> backup"]}}), encoding="utf-8")
            path = ROOT / "examples/office_transfers.tsv"
            options = ("--lists", str(lists), "--large-bytes", "2000000000")
            for expected in ("New incidents: 1", "Already reported (skipped): 1"):
                result = run_analysis(tmp, path, *options)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)
                bundle = json.loads((Path(tmp) / BUNDLE).read_text(encoding="utf-8"))
                incident, = bundle["incidents"]
                self.assertEqual(incident["reasons"], ["BLOCKLISTED"])
                self.assertEqual(incident["blocklist_matches"], {"endpoints": ["backup"],
                                                                 "direction": ["workstation", "backup"]})
                self.assertEqual(set(bundle["transfers"]), {"1"})
                self.assertEqual(bundle["windows"], {})

    def test_bundle_cannot_replace_input_or_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            input_path = Path(tmp) / "input.tsv"
            input_path.write_bytes((ROOT / "examples/office_transfers.tsv").read_bytes())
            state = Path(tmp) / "state.json"
            state.write_text('{"version": 1, "incidents": []}', encoding="utf-8")
            for path in (input_path, state):
                with self.subTest(path=path):
                    original = path.read_bytes()
                    result = run_analysis(tmp, input_path, "--state-file", str(state),
                                          "--reset-state", bundle=path)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Evidence bundle needs a separate file path", result.stderr)
                    self.assertEqual(path.read_bytes(), original)
