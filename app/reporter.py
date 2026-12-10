"""Read machine-readable TSV results and format the final report."""
import csv
from dataclasses import asdict
from datetime import datetime, timezone
from decimal import Decimal
import json


def read_tsv(path):
    with open(path, encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE))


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
    return code

def describe_range(config):
    if not config.start_time and not config.end_time:
        return "all records"
    start = format_time(config.start_time) if config.start_time else "first record"
    end = format_time(config.end_time) if config.end_time else "last record"
    return f"{start} to {end}"


def build_report(input_path, stats, config, baseline, suspicious, incidents):
    lines = ["TRANSFER ANALYSIS REPORT", f"Input: {input_path}",
             f"Total records: {stats.total}", f"Valid transfers: {stats.valid}",
             f"Skipped invalid records: {stats.invalid}", f"Suspicious transfers: {len(suspicious)}",
             f"Detected incidents: {len(incidents)}", "", "DETECTION CONFIGURATION",
             f"Large transfer: >= {format_bytes(config.large_bytes)}",
             f"Repeated transfer: > {format_bytes(config.repeated_bytes)}",
             f"Minimum count: {config.min_count}", f"Window: {config.window_seconds} seconds",
             f"Incident merging gap: {config.merge_gap_seconds} seconds", "",
             "BASELINE (observed behavior; context only)", 
             f"Baseline time range: {describe_range(config)}"]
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
    for row in incidents:
        lines.extend([f"Incident {row['incident_id']}: {row['source']} -> {row['destination']}",
                      f"  Start: {format_time(row['start_time'])}", f"  End:   {format_time(row['end_time'])}",
                      f"  Duration: {int(row['end_time']) - int(row['start_time'])} seconds",
                      f"  Suspicious transfers: {row['transfer_count']}",
                      f"  Total suspicious data: {format_bytes(row['total_bytes'])}",
                      f"  Transfer IDs: {row['transfer_ids']}",
                      f"  Reason codes: {row['reasons']}"])
        lines.extend(f"  Reason: {describe_reason(code, config)}" for code in row["reasons"].split(";"))
    lines.extend(["", "Flags are rule matches only, not confirmed problems."])
    return "\n".join(lines) + "\n"


def describe_transfer(row):
    return {"id": int(row["id"]), "timestamp": int(row["timestamp"]), "source": row["source"],
            "destination": row["destination"], "size_bytes": int(row["size_bytes"])}


def build_incident_report(input_path, stats, config, transfers, suspicious, incidents):
    transfers_by_id = {row["id"]: row for row in transfers}
    metadata = {"input": str(input_path),
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "total_records": stats.total, "valid_transfers": stats.valid,
                "skipped_invalid_records": stats.invalid, "invalid_record_reasons": dict(stats.reasons),
                "suspicious_transfers": len(suspicious), "detected_incidents": len(incidents),
                "config": asdict(config)}
    report = [{"incident_id": int(row["incident_id"]), "source": row["source"], "destination": row["destination"],
               "start_time": int(row["start_time"]), "end_time": int(row["end_time"]),
               "duration_seconds": int(row["end_time"]) - int(row["start_time"]),
               "transfer_count": int(row["transfer_count"]), "total_bytes": int(row["total_bytes"]),
               "reasons": row["reasons"].split(";"),
               "transfers": [describe_transfer(transfers_by_id[transfer_id])
                             for transfer_id in row["transfer_ids"].split(",")]}
              for row in incidents]
    return json.dumps({"metadata": metadata, "incidents": report}, indent=2) + "\n"
