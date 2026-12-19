import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from grouping.config import Config
from app.main import analyze
from app.ui import make_server, timeline_svg
from history.runs import check_run_id, list_runs, load_run, save_run

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class RunHistoryTests(unittest.TestCase):
    def test_runs_are_saved_and_listed_newest_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            runs = Path(tmp) / "runs"
            analyze(EXAMPLES / "normal.csv", Config(), runs_dir=runs)
            report = analyze(EXAMPLES / "mixed.csv", Config(), runs_dir=runs)
            listed = list_runs(runs)
            self.assertEqual(len(listed), 2)
            self.assertTrue(listed[0]["input"].endswith("mixed.csv"))
            meta, saved_report, exported = load_run(runs, listed[0]["run_id"])
            self.assertEqual(meta["detected_incidents"], 2)
            self.assertEqual(len(exported["incidents"]), 2)
            # The saved report is the printed one, without the "Run saved" line.
            self.assertTrue(report.startswith(saved_report))
            self.assertIn(f"Run saved as {listed[0]['run_id']}", report)

    def test_no_runs_dir_saves_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = analyze(EXAMPLES / "mixed.csv", Config(), output_dir=Path(tmp) / "out")
            self.assertNotIn("Run saved", report)

    def test_run_ids(self):
        self.assertEqual(check_run_id("20261219T183005Z-1"), "20261219T183005Z-1")
        for bad in ("../../etc", "20261219T183005Z", "20261219T183005Z-1/../x", "", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check_run_id(bad)

    def test_unfinished_run_is_not_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            runs = Path(tmp)
            (runs / "20261219T183005Z-1").mkdir()  # no meta.json
            (runs / "notes").mkdir()
            self.assertEqual(list_runs(runs), [])

    def test_timeline(self):
        self.assertIn("No incidents", timeline_svg([]))
        incidents = [{"incident_id": 1, "source": "<b>", "destination": "B", "start_time": 0, "end_time": 600,
                      "transfer_count": 3, "total_bytes": 100, "severity_level": "HIGH", "types": ["sustained"]},
                     {"incident_id": 2, "source": "A", "destination": "C", "start_time": 300, "end_time": 300,
                      "transfer_count": 1, "total_bytes": 5, "severity_level": "LOW", "types": ["single_large"]}]
        svg = timeline_svg(incidents)
        self.assertEqual(svg.count("<rect"), 2)
        self.assertNotIn("<b>", svg)
        self.assertIn("&lt;b&gt;", svg)


class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.runs, self.saved = Path(self.tmp.name) / "runs", Path(self.tmp.name) / "saved"
        analyze(EXAMPLES / "mixed.csv", Config(), runs_dir=self.runs)
        self.run_id = list_runs(self.runs)[0]["run_id"]
        self.server = make_server(self.runs, self.saved, port=0)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def get(self, path, data=None):
        with urllib.request.urlopen(self.url + path, data=data) as response:
            return response.status, dict(response.headers), response.read().decode("utf-8")

    def test_select_a_run(self):
        status, _, home = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn(f"/run/{self.run_id}", home)
        _, _, run = self.get(f"/run/{self.run_id}")
        self.assertIn("Incident timeline", run)
        self.assertEqual(run.count("<rect"), 2)
        self.assertIn("A &rarr; B", run)

    def test_download(self):
        _, headers, body = self.get(f"/run/{self.run_id}/incidents.json")
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertEqual(len(json.loads(body)["incidents"]), 2)
        _, headers, body = self.get(f"/run/{self.run_id}/report.txt")
        self.assertTrue(body.startswith("TRANSFER ANALYSIS REPORT"))

    def test_save_to_folder(self):
        _, _, body = self.get(f"/run/{self.run_id}/save", data=b"")
        self.assertIn("Saved report.txt and incidents.json", body)
        self.assertTrue((self.saved / self.run_id / "report.txt").is_file())
        self.assertTrue((self.saved / self.run_id / "incidents.json").is_file())

    def test_bad_paths(self):
        for path in ("/run/../../etc/passwd", "/run/%2E%2E%2F%2E%2E%2Fetc/report.txt", "/run/20261219T000000Z-1",
                     f"/run/{self.run_id}/meta.json", "/nothing"):
            with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as caught:
                self.get(path)
            caught.exception.close()  # an unclosed error response gives a ResourceWarning
            self.assertEqual(caught.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
