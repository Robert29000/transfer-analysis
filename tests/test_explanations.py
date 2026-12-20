
import unittest
from types import SimpleNamespace

from app.explanations import explain_incident


class ExplanationTests(unittest.TestCase):

    def setUp(self):
        self.config = SimpleNamespace(
            large_bytes=1000,
            repeated_bytes=100,
            min_count=3,
            window_seconds=600,
            split_part_bytes=100,
            split_total_bytes=200,
            split_min_count=3,
            split_window_seconds=600,
        )

        self.records = [
            {"id": 1, "timestamp": 1000, "source": "A",
             "destination": "B", "size_bytes": 1200},
            {"id": 2, "timestamp": 1100, "source": "A",
             "destination": "B", "size_bytes": 150},
            {"id": 3, "timestamp": 1200, "source": "A",
             "destination": "B", "size_bytes": 160},
            {"id": 4, "timestamp": 1300, "source": "A",
             "destination": "B", "size_bytes": 170},
        ]

    def test_large_transfer_explanation(self):
        incident = {
            "transfer_ids": "1",
            "reasons": "LARGE_TRANSFER",
            "source": "A",
            "destination": "B",
        }

        result = explain_incident(incident, self.records, self.config)
        evidence = result["explanations"][0]

        self.assertEqual(evidence["threshold_bytes"], 1000)
        self.assertEqual(
            evidence["observed_transfers"][0]["size_bytes"], 1200
        )

    def test_repeated_transfer_explanation(self):
        incident = {
            "transfer_ids": "1,2,3,4",
            "reasons": "REPEATED_TRANSFER",
            "source": "A",
            "destination": "B",
        }

        result = explain_incident(incident, self.records, self.config)
        evidence = result["explanations"][0]

        self.assertEqual(evidence["threshold_count"], 3)
        self.assertEqual(len(evidence["qualifying_windows"]), 1)
        self.assertEqual(
            evidence["qualifying_windows"][0]["observed_count"], 4
        )

    def test_split_transfer_explanation(self):
        split_records = [
            {"id": 2, "timestamp": 1100, "source": "A",
             "destination": "B", "size_bytes": 70},
            {"id": 3, "timestamp": 1200, "source": "A",
             "destination": "B", "size_bytes": 80},
            {"id": 4, "timestamp": 1300, "source": "A",
             "destination": "B", "size_bytes": 90},
        ]

        incident = {
            "transfer_ids": "2,3,4",
            "reasons": "SPLIT_TRANSFER",
            "source": "A",
            "destination": "B",
        }

        result = explain_incident(
            incident, split_records, self.config
        )
        evidence = result["explanations"][0]

        self.assertEqual(evidence["threshold_total_bytes"], 200)
        self.assertEqual(len(evidence["qualifying_windows"]), 1)
        self.assertEqual(
            evidence["qualifying_windows"][0]["observed_total_bytes"],
            240,
        )

    def test_blocklist_explanation(self):
        incident = {
            "transfer_ids": "1,2",
            "reasons": "LARGE_TRANSFER;BLOCKLISTED",
            "source": "A",
            "destination": "B",
        }
        lists = {"blocklist": {"endpoints": {"B", "X"},
                               "directions": {("A", "B")}}}

        result = explain_incident(
            incident, self.records, self.config, lists=lists
        )
        large, blocked = result["explanations"]

        self.assertEqual(large["reason"], "LARGE_TRANSFER")
        self.assertEqual(blocked["reason"], "BLOCKLISTED")
        self.assertEqual(blocked["blocklist_matches"],
                         {"endpoints": ["B"], "direction": ["A", "B"]})
        self.assertEqual(
            [row["transfer_id"] for row in blocked["observed_transfers"]],
            [1, 2],
        )


if __name__ == "__main__":
    unittest.main()
