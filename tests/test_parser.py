import tempfile
import unittest
from pathlib import Path
from parsing.parser import parse_transfers, write_transfers

ROOT = Path(__file__).resolve().parents[1]


class ParserTests(unittest.TestCase):
    def test_mixed(self):
        records, stats = parse_transfers(ROOT / "examples/mixed.csv")
        self.assertEqual((stats.total, stats.valid, stats.invalid), (14, 10, 4))
        self.assertEqual(records[5]["size_bytes"], 1200000000)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "transfers.tsv"
            write_transfers(records, path)
            self.assertEqual(path.read_text().splitlines()[0], "id\ttimestamp\tsource\tdestination\tsize_bytes")
            self.assertEqual(len(path.read_text().splitlines()), 11)

    def test_malformed_quote_and_tsv(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.tsv"
            path.write_text('time\tsrc\tdst\tsize_mb\n"broken\n0\tA\tB\t31\n1\tA\tB\t1\textra\n')
            records, stats = parse_transfers(path)
            self.assertEqual((stats.valid, stats.invalid), (1, 2))
            self.assertEqual(records[0]["size_bytes"], 31000000)

    def test_empty_and_missing(self):
        records, stats = parse_transfers(ROOT / "examples/empty.csv")
        self.assertEqual((records, stats.total), ([], 0))
        with self.assertRaises(FileNotFoundError):
            parse_transfers(ROOT / "examples/nonexistent.csv")
