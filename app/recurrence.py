"""Find recurring activity for each direction."""

from bisect import bisect_left

from grouping.window import group_transfers

DAY_SECONDS = 86_400
SCHEDULE_TOLERANCE_SECONDS = 1_800
PERIODS = (("daily", DAY_SECONDS), ("weekly", 7 * DAY_SECONDS))


def activity_bursts(records, reasons_by_id, gap_seconds):
    bursts = []
    for record in records:
        timestamp = record["timestamp"]
        if not bursts or timestamp - bursts[-1]["end_time"] > gap_seconds:
            bursts.append({"start_time": timestamp, "end_time": timestamp,
                           "transfer_count": 0, "total_bytes": 0, "flag_reasons": set()})
        burst = bursts[-1]
        burst["end_time"] = timestamp
        burst["transfer_count"] += 1
        burst["total_bytes"] += record["size_bytes"]
        burst["flag_reasons"].update(reasons_by_id.get(record["id"], ()))
    return bursts


def find_cadence(starts, timestamp):
    for cadence, period in PERIODS:
        for expected in (timestamp - period, timestamp + period):
            index = bisect_left(starts, expected - SCHEDULE_TOLERANCE_SECONDS)
            if index < len(starts) and starts[index] <= expected + SCHEDULE_TOLERANCE_SECONDS:
                return cadence
    return "irregular"


def find_repeat_patterns(records, suspicious, gap_seconds):
    reasons_by_id = {int(row["id"]): row["reasons"].split(";") for row in suspicious}
    patterns = []
    for (source, destination), group in sorted(group_transfers(records).items()):
        bursts = activity_bursts(group, reasons_by_id, gap_seconds)
        if len(bursts) < 2:
            continue
        starts = [burst["start_time"] for burst in bursts]
        for burst in bursts:
            cadence = find_cadence(starts, burst["start_time"])
            reasons = sorted(burst["flag_reasons"])
            burst["cadence"] = cadence
            burst["classification"] = "suspicious" if reasons or cadence == "irregular" else "routine"
            burst["flag_reasons"] = reasons
        patterns.append({"source": source, "destination": destination, "occurrences": bursts})
    return patterns
