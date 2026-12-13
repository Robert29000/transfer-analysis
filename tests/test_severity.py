
import unittest

from app.severity import assign_severity


class SeverityTests(unittest.TestCase):

    def setUp(self):
        self.incidents = [
            {
                "source": "A",
                "destination": "B",
                "start_time": "0",
                "end_time": "60",
                "transfer_count": "5",
                "total_bytes": "500000000",
            },
            {
                "source": "A",
                "destination": "B",
                "start_time": "1000",
                "end_time": "1600",
                "transfer_count": "10",
                "total_bytes": "1000000000",
            },
            {
                "source": "C",
                "destination": "D",
                "start_time": "0",
                "end_time": "0",
                "transfer_count": "1",
                "total_bytes": "1000000",
            },
        ]

    def test_repetition_count(self):
        results = assign_severity(self.incidents)

        self.assertEqual(results[0]["repetition_count"], 2)
        self.assertEqual(results[1]["repetition_count"], 2)
        self.assertEqual(results[2]["repetition_count"], 1)

    def test_score_is_between_zero_and_one_hundred(self):
        results = assign_severity(self.incidents)

        for incident in results:
            self.assertGreaterEqual(incident["severity_score"], 0)
            self.assertLessEqual(incident["severity_score"], 100)

    def test_high_severity(self):
        incident = [{
            "source": "A",
            "destination": "B",
            "start_time": "0",
            "end_time": "3600",
            "transfer_count": "10",
            "total_bytes": "1000000000",
        }]

        result = assign_severity(incident)

        self.assertEqual(result[0]["severity_score"], 80)
        self.assertEqual(result[0]["severity_level"], "HIGH")

    def test_low_severity(self):
        incident = [{
            "source": "A",
            "destination": "B",
            "start_time": "0",
            "end_time": "0",
            "transfer_count": "1",
            "total_bytes": "1000",
        }]

        result = assign_severity(incident)

        self.assertEqual(result[0]["severity_level"], "LOW")

    def test_original_incidents_are_not_modified(self):
        original = [incident.copy() for incident in self.incidents]

        assign_severity(self.incidents)

        self.assertEqual(self.incidents, original)


if __name__ == "__main__":
    unittest.main()
