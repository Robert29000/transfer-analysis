"""Merge several runs into one report without duplicate incidents (Task 7).

    python3 -m app.combine RUN RUN [RUN ...]
    python3 -m app.combine RUN RUN --json combined.json

Each RUN can be a saved run id (see .transfer-analysis/runs), a run folder or an
--output-dir folder, or an incidents.json file, as in app.compare.

- Incidents are the same when they have the same source and destination and their time
  ranges overlap (rerun/seen.py). Matches chain: if A matches B and B matches C, all
  three become one incident.
- A combined incident covers the whole time range. Its transfers are deduplicated between
  runs by time, endpoints and size (row ids are not used, because they change between
  files). Identical transfers inside one run are separate transfers, so all are kept.
  Its reasons and types are joined, and it keeps the highest severity.
- "Found in" lists the runs and incident ids it came from.
"""
import argparse
import json
from pathlib import Path
import sys

from rerun.seen import same_incident
from .compare import DEFAULT_RUNS_DIR, find_incidents_file, load_incidents
from .reporter import format_bytes, format_time


def group_incidents(runs):
    """Groups of (label, incident) that are the same incident."""
    groups = []
    for label, _, incidents in runs:
        for incident in incidents:
            matching = [group for group in groups if any(same_incident(incident, other) for _, other in group)]
            merged = [item for group in matching for item in group] + [(label, incident)]
            groups = [group for group in groups if group not in matching] + [merged]
    return groups


def merge_transfers(group):
    """Transfers of all runs; identical ones count as often as in the run that has the most."""
    by_run = {}
    for label, incident in group:
        for transfer in incident["transfers"]:
            key = (transfer["timestamp"], transfer["source"], transfer["destination"], transfer["size_bytes"])
            # Ids are unique inside a run, so they tell identical transfers apart.
            by_run.setdefault(key, {}).setdefault(label, {})[transfer["id"]] = transfer
    merged = [transfer for runs in by_run.values() for transfer in max(runs.values(), key=len).values()]
    return sorted(merged, key=lambda transfer: transfer["timestamp"])


def combine_group(group):
    incidents = [incident for _, incident in group]
    transfers = merge_transfers(group)
    worst = max(incidents, key=lambda incident: int(incident["severity_score"]))
    return {"source": incidents[0]["source"], "destination": incidents[0]["destination"],
            "start_time": min(incident["start_time"] for incident in incidents),
            "end_time": max(incident["end_time"] for incident in incidents),
            "transfer_count": len(transfers), "total_bytes": sum(transfer["size_bytes"] for transfer in transfers),
            "severity_level": worst["severity_level"], "severity_score": int(worst["severity_score"]),
            "types": sorted({kind for incident in incidents for kind in incident["types"]}),
            "reasons": sorted({reason for incident in incidents for reason in incident["reasons"]}),
            "found_in": [{"run": label, "incident_id": incident["incident_id"]} for label, incident in group],
            "transfers": transfers}


def combine_runs(runs):
    combined = sorted((combine_group(group) for group in group_incidents(runs)),
                      key=lambda incident: (incident["start_time"], incident["source"], incident["destination"]))
    for number, incident in enumerate(combined, 1):
        incident["incident_id"] = number
    return combined


def build_combined_report(runs, combined):
    total = sum(len(incidents) for _, _, incidents in runs)
    lines = ["COMBINED REPORT", f"Runs merged: {len(runs)}"]
    lines.extend(f"  {label}: input {metadata['input']}, {len(incidents)} incidents"
                 for label, metadata, incidents in runs)
    lines.extend([f"Incidents in all runs: {total}", f"Combined incidents: {len(combined)}",
                  f"Duplicates removed: {total - len(combined)}", "", "INCIDENTS"])
    for incident in combined:
        found = ", ".join(f"{item['run']} #{item['incident_id']}" for item in incident["found_in"])
        lines.extend([f"Incident {incident['incident_id']}: {incident['source']} -> {incident['destination']}",
                      f"  Time: {format_time(incident['start_time'])} - {format_time(incident['end_time'])}",
                      f"  Transfers: {incident['transfer_count']}, total {format_bytes(incident['total_bytes'])}",
                      f"  Severity: {incident['severity_level']} ({incident['severity_score']}/100)",
                      f"  Reasons: {', '.join(incident['reasons'])}",
                      f"  Found in: {found}"])
    lines.extend(["", "Flags are rule matches only, not confirmed problems."])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Merge several runs into one report without duplicate incidents")
    parser.add_argument("runs", nargs="+", metavar="RUN", help="Run id, folder or incidents.json (two or more)")
    parser.add_argument("--json", type=Path, metavar="FILE", help="Also save the combined incidents as JSON")
    parser.add_argument("--runs-dir", type=Path, default=DEFAULT_RUNS_DIR, help=f"default {DEFAULT_RUNS_DIR}")
    args = parser.parse_args(argv)
    if len(args.runs) < 2:
        parser.error("give at least two runs to merge")
    try:
        if args.json is not None:
            inputs = {find_incidents_file(run, args.runs_dir).resolve() for run in args.runs}
            if args.json.resolve() in inputs:
                raise ValueError(f"--json would overwrite an input: {args.json}")
        runs = [load_incidents(run, args.runs_dir) for run in args.runs]
        combined = combine_runs(runs)
        if args.json is not None:
            metadata = {"runs": [{"run": label, "input": metadata["input"], "incidents": len(incidents)}
                                 for label, metadata, incidents in runs],
                        "combined_incidents": len(combined)}
            args.json.write_text(json.dumps({"metadata": metadata, "incidents": combined}, indent=2) + "\n",
                                 encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(build_combined_report(runs, combined), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
