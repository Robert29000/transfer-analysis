
"""Group suspicious incidents into similarity clusters."""


def _time_gap(first, second):
    """Return the gap in seconds between two time intervals."""
    first_start = int(first["start_time"])
    first_end = int(first["end_time"])
    second_start = int(second["start_time"])
    second_end = int(second["end_time"])

    if first_start <= second_end and second_start <= first_end:
        return 0

    if first_end < second_start:
        return second_start - first_end

    return first_start - second_end


def _similar_size(first, second, tolerance):
    """Check whether two incident sizes are sufficiently similar."""
    first_size = float(first["total_bytes"])
    second_size = float(second["total_bytes"])

    largest = max(first_size, second_size)

    if largest == 0:
        return True

    difference = abs(first_size - second_size) / largest

    return difference <= tolerance


def _similar(first, second, max_time_gap, size_tolerance):
    """Check whether two incidents belong to the same cluster."""
    same_endpoints = (
        first["source"] == second["source"]
        and first["destination"] == second["destination"]
    )

    close_in_time = _time_gap(first, second) <= max_time_gap

    similar_sizes = _similar_size(
        first,
        second,
        size_tolerance
    )

    return same_endpoints and close_in_time and similar_sizes


def cluster_incidents(
    incidents,
    max_time_gap=172800,
    size_tolerance=0.25
):
    """
    Return incident copies with cluster IDs.

    Only clusters containing at least two incidents receive a cluster ID.
    Unclustered incidents receive cluster_id=None.
    """

    if max_time_gap < 0:
        raise ValueError("max_time_gap must be nonnegative")

    if not 0 <= size_tolerance <= 1:
        raise ValueError("size_tolerance must be between 0 and 1")

    ordered = sorted(
        enumerate(incidents),
        key=lambda item: (
            int(item[1]["start_time"]),
            item[0]
        )
    )

    clusters = []

    for original_index, incident in ordered:
        placed = False

        for cluster in clusters:
            if all(
                _similar(
                    incident,
                    member,
                    max_time_gap,
                    size_tolerance
                )
                for _, member in cluster
            ):
                cluster.append((original_index, incident))
                placed = True
                break

        if not placed:
            clusters.append([(original_index, incident)])

    results = [None] * len(incidents)
    cluster_number = 0

    for cluster in clusters:
        if len(cluster) >= 2:
            cluster_number += 1
            cluster_id = f"C{cluster_number}"
        else:
            cluster_id = None

        for original_index, incident in cluster:
            enriched = incident.copy()
            enriched["cluster_id"] = cluster_id
            enriched["cluster_size"] = len(cluster)
            results[original_index] = enriched

    return results
