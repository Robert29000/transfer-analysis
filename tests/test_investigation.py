import unittest

from app.investigation import investigate_incidents


class InvestigationTests(unittest.TestCase):

    def setUp(self):
        self.incidents = [{
            "incident_id": "1",
            "source": "192.0.2.1",
            "destination": "192.0.2.2",
            "start_time": "1000",
            "end_time": "1100",
            "transfer_count": "2",
            "total_bytes": "5000",
            "reasons": "LARGE_TRANSFER",
            "transfer_ids": "10,11",
            "severity_level": "MEDIUM",
            "severity_score": "38",
        }]

        self.records = [
            {
                "id": 10,
                "timestamp": 1000,
                "size_bytes": 2000,
                "source": "192.0.2.1",
                "destination": "192.0.2.2",
            },
            {
                "id": 11,
                "timestamp": 1100,
                "size_bytes": 3000,
                "source": "192.0.2.1",
                "destination": "192.0.2.2",
            },
        ]

    def test_select_incident_displays_details(self):
        responses = iter(["1", "q"])
        output = []

        investigate_incidents(
            self.incidents,
            self.records,
            input_fn=lambda _: next(responses),
            output_fn=output.append,
        )

        result = "\n".join(output)

        self.assertIn("INCIDENT DETAILS", result)
        self.assertIn("192.0.2.1", result)
        self.assertIn("Duration: 100 seconds", result)
        self.assertIn("Severity: MEDIUM", result)
        self.assertIn("Severity score: 38", result)
        self.assertIn("Transfer 10", result)
        self.assertIn("Transfer 11", result)

    def test_invalid_selection_is_handled(self):
        responses = iter(["abc", "q"])
        output = []

        investigate_incidents(
            self.incidents,
            self.records,
            input_fn=lambda _: next(responses),
            output_fn=output.append,
        )

        self.assertTrue(
            any("Invalid selection" in line for line in output)
        )

    def test_empty_incident_list(self):
        output = []

        investigate_incidents(
            [],
            self.records,
            input_fn=lambda _: "q",
            output_fn=output.append,
        )

        self.assertIn(
            "No incidents available for investigation.",
            output,
        )


if __name__ == "__main__":
    unittest.main()
