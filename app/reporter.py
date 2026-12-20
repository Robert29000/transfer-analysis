"""Read machine-readable TSV results and format the final report."""
from collections import Counter
import csv
from dataclasses import asdict
from datetime import datetime, timezone
from decimal import Decimal
from .explanations import explain_incident
import json

from grouping.window import create_windows
from rules.lists import BLOCKLISTED


def read_tsv(path):
    with open(path, encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE))


def select_incidents(incidents, incident_types):
    selected = set(incident_types)
    return [row for row in incidents if selected.intersection(row["types"].split(";"))]


def format_bytes(value):
    if value == "NA":
        return "N/A"
    number = Decimal(value)
    for label, divisor in (("TB", 10**12), ("GB", 10**9), ("MB", 10**6), ("KB", 1000)):
        if number >= divisor:
            return f"{number / divisor:,.2f} {label}"
    return f"{number:,.2f} B"


def format_time(value):
    return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def describe_reason(code, config):
    if code == "LARGE_TRANSFER":
        return f"Individual transfer >= {format_bytes(config.large_bytes)}"
    if code == "REPEATED_TRANSFER":
        return (f"At least {config.min_count} transfers each > {format_bytes(config.repeated_bytes)} "
                f"within {config.window_seconds} seconds, same directional pair")
    if code == "SPLIT_TRANSFER":
        return (f"At least {config.split_min_count} positive parts each < {format_bytes(config.split_part_bytes)} "
                f"within {config.split_window_seconds} seconds, totaling > {format_bytes(config.split_total_bytes)}, "
                "same directional pair")
    if code == BLOCKLISTED:
        return f"{BLOCKLISTED}: source, destination or direction is on the blocklist"
    return code

def describe_range(config):
    if not config.start_time and not config.end_time:
        return "all records"
    start = format_time(config.start_time) if config.start_time else "first record"
    end = format_time(config.end_time) if config.end_time else "last record"
    return f"{start} to {end}"


def describe_normal(windows):
    end = max(end for _, end in windows)
    label = "window" if len(windows) == 1 else "windows"
    return f"  {format_time(windows[0][0])} - {format_time(end)}  normal   {len(windows)} {label} folded into this time range"


def describe_timeline(config, records, suspicious):
    # TSV ids are strings; parsed records keep them as int.
    records_by_id = {record["id"]: record for record in records}
    reasons_by_id = {int(row["id"]): row["reasons"].split(";") for row in suspicious}
    # Timeline windows have their own size, separate from the detection windows.
    transfer_ids_by_window = {}
    for window_id, transfer_id in create_windows(records, config.timeline_seconds):
        transfer_ids_by_window.setdefault(window_id, []).append(transfer_id)

    timeline = []
    for transfer_ids in transfer_ids_by_window.values():
        timestamps = [records_by_id[transfer_id]["timestamp"] for transfer_id in transfer_ids]
        start, end = min(timestamps), max(timestamps)
        # Keep windows fully inside the range; 0 means no limit on that side.
        if (config.start_time and start < config.start_time) or (config.end_time and end > config.end_time):
            continue
        reasons = sorted({code for transfer_id in transfer_ids for code in reasons_by_id.get(transfer_id, [])})
        timeline.append((start, end, transfer_ids, reasons))
    timeline.sort(key=lambda window: (window[0], window[1]))

    flagged = sum(1 for window in timeline if window[3])
    lines = ["", "TIMELINE (normal vs flagged windows)", f"Time range: {describe_range(config)}",
             f"Windows: {len(timeline)} total, {len(timeline) - flagged} normal, {flagged} flagged"]
    if not timeline:
        lines.append("No windows in the selected time range.")
    # Fold each run of normal windows into one line.
    normal = []
    for start, end, transfer_ids, reasons in timeline:
        if not reasons:
            normal.append((start, end))
            continue
        if normal:
            lines.append(describe_normal(normal))
            normal = []
        row = records_by_id[transfer_ids[0]]
        lines.append(f"  {format_time(start)} - {format_time(end)}  FLAGGED  "
                     f"{row['source']} -> {row['destination']}  {len(transfer_ids)} transfers  {';'.join(reasons)}")
    if normal:
        lines.append(describe_normal(normal))
    return lines


def describe_repeats(patterns):
    counts = Counter(burst["classification"] for pattern in patterns for burst in pattern["occurrences"])
    lines = ["", "REPEATED ACTIVITY",
             f"Repeated activity: {counts['routine']} routine, {counts['suspicious']} suspicious"]
    for pattern in patterns:
        lines.append(f"  {pattern['source']} -> {pattern['destination']}")
        for burst in pattern["occurrences"]:
            details = f"{burst['classification']} ({burst['cadence']})"
            if burst["flag_reasons"]:
                details += f" [{', '.join(burst['flag_reasons'])}]"
            lines.append(f"    {format_time(burst['start_time'])}  {details}  "
                         f"{burst['transfer_count']} transfers  {format_bytes(burst['total_bytes'])}")
    return lines


def build_report(input_path, stats, config, baseline, suspicious, incidents, records,
                 rerun_lines=None, repeat_patterns=(),
                 baseline_lines=None, lists=None):
    selected = select_incidents(incidents, config.incident_types)
    lines = ["TRANSFER ANALYSIS REPORT", f"Input: {input_path}",
             f"Total records: {stats.total}", f"Valid transfers: {stats.valid}",
             f"Skipped invalid records: {stats.invalid}", f"Suspicious transfers: {len(suspicious)}",
             f"Detected incidents: {len(incidents)}", f"Shown incidents: {len(selected)}",
             "", "DETECTION CONFIGURATION",
             f"Large transfer: >= {format_bytes(config.large_bytes)}",
             f"Repeated transfer: > {format_bytes(config.repeated_bytes)}",
             f"Minimum count: {config.min_count}", f"Window: {config.window_seconds} seconds",
             f"Split parts: 0 < size < {format_bytes(config.split_part_bytes)}",
             f"Split total: > {format_bytes(config.split_total_bytes)}",
             f"Split minimum count: {config.split_min_count}", f"Split window: {config.split_window_seconds} seconds",
             f"Incident merging gap: {config.merge_gap_seconds} seconds",
             f"Incident types shown: {', '.join(config.incident_types)}", *(rerun_lines or []), "",
             "BASELINE (observed behavior; context only)", 
             # Task 1: a saved baseline describes itself; a built one uses the run's range.
             *(baseline_lines or [f"Baseline time range: {describe_range(config)}"])]
    for row in baseline:
        label = "Overall" if row["scope"] == "ALL" else f"{row['source']} -> {row['destination']}"
        lines.append(f"{label}: count={row['transfer_count']}; total={format_bytes(row['total_bytes'])}; "
                     f"mean={format_bytes(row['mean_bytes'])}; median={format_bytes(row['median_bytes'])}; "
                     f"min={format_bytes(row['min_bytes'])}; max={format_bytes(row['max_bytes'])}; "
                     f"transfers/hour={row['transfers_per_hour']}")
    if stats.reasons:
        lines.extend(["", "INVALID RECORD REASONS"])
        lines.extend(f"{reason}: {count}" for reason, count in sorted(stats.reasons.items()))
    lines.extend(["", "INCIDENTS"])
    if not incidents:
        lines.append("No suspicious activity satisfied the configured rules.")
    elif not selected:
        lines.append("No incidents match the selected types.")
    for row in selected:
        lines.extend([f"Incident {row['incident_id']}: {row['source']} -> {row['destination']}",
                      f"  Types: {', '.join(row['types'].split(';'))}",
                      f"  Start: {format_time(row['start_time'])}", f"  End:   {format_time(row['end_time'])}",
                      f"  Duration: {int(row['end_time']) - int(row['start_time'])} seconds",
                      f"  Suspicious transfers: {row['transfer_count']}",
                      f"  Total suspicious data: {format_bytes(row['total_bytes'])}",
                      f"  Transfer IDs: {row['transfer_ids']}",
                      f"  Reason codes: {row['reasons']}",
                      f"  Severity: {row['severity_level']} ({row['severity_score']}/100)",
                      f"  Repetition count: {row['repetition_count']}",
                      f"  Cluster: {row['cluster_id'] or 'Unclustered'}",
                      f"  Cluster size: {row['cluster_size']}"])
        lines.extend(f"  Reason: {describe_reason(code, config)}" for code in row["reasons"].split(";"))
        evidence = explain_incident(row, records, config, baseline, lists)

        lines.append("  EVIDENCE AND BASELINE COMPARISON:")
        lines.extend(
            "    " + line
            for line in json.dumps(evidence, indent=2).splitlines()
        )
    lines.extend(describe_repeats(repeat_patterns))
    lines.extend(describe_timeline(config, records, suspicious))
    lines.extend(["", "Flags are rule matches only, not confirmed problems."])
    return "\n".join(lines) + "\n"


def build_incident_report(input_path, stats, config, records, suspicious, incidents, repeat_patterns=()):
    selected = select_incidents(incidents, config.incident_types)
    records_by_id = {record["id"]: record for record in records}
    metadata = {"input": str(input_path),
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "total_records": stats.total, "valid_transfers": stats.valid,
                "skipped_invalid_records": stats.invalid, "invalid_record_reasons": dict(stats.reasons),
                "suspicious_transfers": len(suspicious), "detected_incidents": len(incidents),
                "shown_incidents": len(selected),
                "config": asdict(config)}
    report = [{"incident_id": int(row["incident_id"]), "source": row["source"], "destination": row["destination"],
               "types": row["types"].split(";"),
               "start_time": int(row["start_time"]), "end_time": int(row["end_time"]),
               "duration_seconds": int(row["end_time"]) - int(row["start_time"]),
               "transfer_count": int(row["transfer_count"]), "total_bytes": int(row["total_bytes"]),
               "severity_level": row["severity_level"], "severity_score": row["severity_score"],
               "reasons": row["reasons"].split(";"),
               "transfers": [records_by_id[int(transfer_id)] for transfer_id in row["transfer_ids"].split(",")]}
              for row in selected]
    return json.dumps({"metadata": metadata, "incidents": report, "repeat_patterns": repeat_patterns}, indent=2) + "\n"
