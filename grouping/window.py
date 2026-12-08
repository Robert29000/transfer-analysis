"""Directional groups and overlapping sliding windows."""
from collections import defaultdict
import csv


def group_transfers(records):
    groups = defaultdict(list)
    for record in records:
        groups[record["source"], record["destination"]].append(record)
    for group in groups.values():
        group.sort(key=lambda r: (r["timestamp"], r["id"]))
    return groups


def create_windows(records, window_seconds=600):
    """Yield maximal trailing windows; inclusive boundary, each pair separately.

    A monotonic left pointer avoids scanning older events repeatedly.
    Emitting membership costs O(number of memberships), which can be quadratic
    for dense windows; this is inherent in the agreed explicit TSV interface.
    """
    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("window_seconds must be a positive integer")
    window_id = 0
    for _, group in sorted(group_transfers(records).items()):
        left = 0
        for right, record in enumerate(group):
            while record["timestamp"] - group[left]["timestamp"] > window_seconds:
                left += 1
            # Skip windows that are strictly contained in the next one.
            # The maximal next window preserves every qualifying subset.
            if right + 1 < len(group) and group[right + 1]["timestamp"] - group[left]["timestamp"] <= window_seconds:
                continue
            window_id += 1
            for i in range(left, right + 1):
                yield (f"W{window_id}", group[i]["id"])


def write_windows(records, path, window_seconds=600):
    with open(path, "w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("window_id", "transfer_id"))
        writer.writerows(create_windows(records, window_seconds))
