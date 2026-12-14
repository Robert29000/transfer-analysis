
import unittest

from app.clustering import cluster_incidents


class ClusteringTests(unittest.TestCase):

    def setUp(self):
        self.incidents = [
            {
                "source": "A",
                "destination": "B",
                "start_time": "0",
                "end_time": "10",
                "total_bytes": "100000000",
            },
            {
                "source": "A",
                "destination": "B",
                "start_time": "500",
                "end_time": "510",
                "total_bytes": "110000000",
            },
            {
                "source": "A",
                "destination": "B",
                "start_time": "200000",
                "end_time": "200010",
                "total_bytes": "100000000",
            },
            {
                "source": "B",
                "destination": "A",
                "start_time": "100",
                "end_time": "110",
                "total_bytes": "100000000",
            },
            {
                "source": "A",
                "destination": "B",
                "start_time": "100",
                "end_time": "110",
                "total_bytes": "200000000",
            },
        ]

    def test_similar_incidents_are_clustered(self):
        results = cluster_incidents(self.incidents)

        self.assertEqual(results[0]["cluster_id"], "C1")
        self.assertEqual(results[1]["cluster_id"], "C1")
        self.assertEqual(results[0]["cluster_size"], 2)

    def test_distant_incident_is_not_clustered(self):
        results = cluster_incidents(self.incidents)

        self.assertIsNone(results[2]["cluster_id"])

    def test_reversed_direction_is_not_clustered(self):
        results = cluster_incidents(self.incidents)

        self.assertIsNone(results[3]["cluster_id"])

    def test_different_sizes_are_not_clustered(self):
        results = cluster_incidents(self.incidents)

        self.assertIsNone(results[4]["cluster_id"])

    def test_custom_time_gap(self):
        incidents = self.incidents[:2]

        results = cluster_incidents(
            incidents,
            max_time_gap=100
        )

        self.assertIsNone(results[0]["cluster_id"])
        self.assertIsNone(results[1]["cluster_id"])

    def test_invalid_size_tolerance(self):
        with self.assertRaises(ValueError):
            cluster_incidents(self.incidents, size_tolerance=1.5)

    def test_original_incidents_are_not_modified(self):
        original = [incident.copy() for incident in self.incidents]

        cluster_incidents(self.incidents)

        self.assertEqual(self.incidents, original)


if __name__ == "__main__":
    unittest.main()
