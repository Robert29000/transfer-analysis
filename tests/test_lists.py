import json
import tempfile
import unittest
from pathlib import Path
from grouping.config import Config
from app.main import analyze
from app.reporter import read_tsv
from rules.lists import load_lists, apply_lists, BLOCKLISTED

ROOT = Path(__file__).resolve().parents[1]


def record(id, source, destination, size=1):
    return {"id": id, "timestamp": id * 10, "source": source, "destination": destination, "size_bytes": size}


def row(id, source, destination, reasons="LARGE_TRANSFER"):
    return {"id": str(id), "timestamp": str(id * 10), "source": source, "destination": destination,
            "size_bytes": "1", "reasons": reasons}


class ListsTests(unittest.TestCase):
    def write(self, folder, data):
        path = Path(folder) / "lists.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_load(self):
        lists = load_lists(ROOT / "examples" / "lists.json")
        self.assertEqual(lists["allowlist"]["directions"], {("A", "B")})
        self.assertEqual(lists["blocklist"]["endpoints"], {"203.0.113.66"})

    def test_bad_files(self):
        bad = ({"allow": {}}, {"allowlist": {"endpoints": "A"}}, {"blocklist": {"directions": ["A B"]}},
               {"blocklist": {"hosts": []}}, [])
        with tempfile.TemporaryDirectory() as tmp:
            for data in bad:
                with self.subTest(data=data), self.assertRaises(ValueError):
                    load_lists(self.write(tmp, data))

    def test_rules(self):
        records = [record(1, "A", "B"), record(2, "B", "A"), record(3, "X", "Y"), record(4, "E", "F"), record(5, "A", "B")]
        suspicious = [row(1, "A", "B"), row(2, "B", "A"), row(5, "A", "B")]
        lists = {"allowlist": {"endpoints": {"E"}, "directions": {("A", "B")}},
                 "blocklist": {"endpoints": {"X"}, "directions": {("E", "F")}}}
        result = apply_lists(suspicious, records, lists)
        # 1 and 5: allowlisted direction; 2: other direction, kept; 3: blocklisted endpoint;
        # 4: on both lists, the blocklist wins.
        self.assertEqual([int(r["id"]) for r in result], [2, 3, 4])
        self.assertEqual(result[0]["reasons"], "LARGE_TRANSFER")
        self.assertEqual({r["reasons"] for r in result[1:]}, {BLOCKLISTED})

    def test_blocklist_keeps_other_reasons(self):
        lists = {"allowlist": {"endpoints": set(), "directions": set()},
                 "blocklist": {"endpoints": {"B"}, "directions": set()}}
        result = apply_lists([row(1, "A", "B")], [record(1, "A", "B")], lists)
        self.assertEqual(result[0]["reasons"], "LARGE_TRANSFER;BLOCKLISTED")

    def test_pipeline(self):
        # mixed.csv flags A -> B (ids 3, 4, 5) and C -> D (id 6).
        with tempfile.TemporaryDirectory() as tmp:
            lists = self.write(tmp, {"allowlist": {"directions": ["A -> B"]},
                                     "blocklist": {"endpoints": ["A"], "directions": ["C -> D"]}})
            report = analyze(ROOT / "examples" / "mixed.csv", Config(), output_dir=tmp, lists_path=lists)
            suspicious = read_tsv(Path(tmp) / "suspicious.tsv")
            # A is blocklisted, so every A transfer is flagged, even the allowlisted A -> B ones.
            self.assertEqual([int(r["id"]) for r in suspicious], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
            self.assertIn("Reason: BLOCKLISTED", report)

            lists = self.write(tmp, {"allowlist": {"directions": ["A -> B"]}})
            analyze(ROOT / "examples" / "mixed.csv", Config(), output_dir=tmp, lists_path=lists)
            self.assertEqual([int(r["id"]) for r in read_tsv(Path(tmp) / "suspicious.tsv")], [6])

    def test_blocklist_only_incident_is_shown(self):
        # A -> C is flagged only by the blocklist, so its only type is blocklisted.
        with tempfile.TemporaryDirectory() as tmp:
            lists = self.write(tmp, {"blocklist": {"directions": ["A -> C"]}})
            for types, shown in ((Config().incident_types, True), (("blocklisted",), True), (("sustained",), False)):
                with self.subTest(types=types):
                    report = analyze(ROOT / "examples" / "mixed.csv", Config(incident_types=types),
                                     output_dir=tmp, lists_path=lists)
                    self.assertEqual("Incident 2: A -> C" in report, shown)
                    self.assertEqual('"blocklist_matches"' in report, shown)
                    exported = json.loads((Path(tmp) / "incidents.json").read_text())["incidents"]
                    blocked = [i for i in exported if (i["source"], i["destination"]) == ("A", "C")]
                    self.assertEqual([i["types"] for i in blocked], [["blocklisted"]] if shown else [])
