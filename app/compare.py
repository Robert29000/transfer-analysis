"""Compare the incidents of two runs (Task 2).

    python3 -m app.compare OLD NEW
    python3 -m app.compare            # the two newest saved runs

OLD and NEW can each be a saved run id (see .transfer-analysis/runs), a run folder or
an --output-dir folder, or an incidents.json file.

- NEW: in the new run only.
- RESOLVED: in the old run only.
- RECURRING: in both. Changes in transfers, size, severity or reasons are shown.

Two incidents are the same when they have the same source and destination and their
time ranges overlap, as in reruns (rerun/seen.py). Row numbers and incident ids are
not used, so a run on a copy of the file with some rows changed still matches.
"""
import argparse
import json
from pathlib import Path
import sys

from history import runs as saved_runs
from rerun.seen import same_incident
from .reporter import format_bytes, format_time

DEFAULT_RUNS_DIR = Path(".transfer-analysis") / "runs"


def find_incidents_file(value, runs_dir):
    """incidents.json for a run id, a folder or a file."""
    path = Path(value).expanduser()
    if path.is_file():
        return path
    if path.is_dir():
        path = path / "incidents.json"
    elif saved_runs.RUN_ID_PATTERN.fullmatch(value):
        path = Path(runs_dir) / value / "incidents.json"
    if not path.is_file():
        raise ValueError(f"No run or incidents.json found for {value!r}")
    return path


def load_incidents(value, runs_dir=DEFAULT_RUNS_DIR):
    """(label, metadata, incidents) of one run."""
    path = find_incidents_file(value, runs_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return value, data["metadata"], data["incidents"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"{path} is not an incidents.json export") from exc


def compare_incidents(old, new):
    """Split incidents into new, resolved and recurring (new incident, matching old ones)."""
    added, recurring, matched = [], [], []
    for incident in new:
        previous = [item for item in old if same_incident(incident, item)]
        if previous:
            recurring.append((incident, previous))
            matched.extend(previous)
        else:
            added.append(incident)
    resolved = [item for item in old if not any(item is seen for seen in matched)]
    return added, resolved, recurring


def describe_incident(incident):
    return (f"{incident['source']} -> {incident['destination']}  "
            f"{format_time(incident['start_time'])} - {format_time(incident['end_time'])}  "
            f"{incident['transfer_count']} transfers  {format_bytes(incident['total_bytes'])}  "
            f"{incident['severity_level']}  [{', '.join(incident['reasons'])}]")


def describe_changes(incident, previous):
    old_count = sum(item["transfer_count"] for item in previous)
    old_bytes = sum(item["total_bytes"] for item in previous)
    changes = []
    if incident["transfer_count"] != old_count:
        changes.append(f"{incident['transfer_count'] - old_count:+d} transfers")
    if incident["total_bytes"] != old_bytes:
        sign = "+" if incident["total_bytes"] > old_bytes else "-"
        changes.append(f"{sign}{format_bytes(abs(incident['total_bytes'] - old_bytes))}")
    old_levels = sorted({item["severity_level"] for item in previous})
    if old_levels != [incident["severity_level"]]:
        changes.append(f"severity {'/'.join(old_levels)} -> {incident['severity_level']}")
    new_reasons = set(incident["reasons"]) - {reason for item in previous for reason in item["reasons"]}
    if new_reasons:
        changes.append(f"new reasons {', '.join(sorted(new_reasons))}")
    if len(previous) > 1:
        changes.append(f"joins {len(previous)} old incidents")
    return "; ".join(changes) or "unchanged"


def build_comparison(old_run, new_run):
    (old_label, old_meta, old), (new_label, new_meta, new) = old_run, new_run
    added, resolved, recurring = compare_incidents(old, new)
    lines = ["RUN COMPARISON",
             f"Old run: {old_label} (input {old_meta['input']}, {len(old)} incidents)",
             f"New run: {new_label} (input {new_meta['input']}, {len(new)} incidents)",
             f"New incidents: {len(added)}", f"Resolved incidents: {len(resolved)}",
             f"Recurring incidents: {len(recurring)}"]
    if old_meta.get("config", {}).get("incident_types") != new_meta.get("config", {}).get("incident_types"):
        lines.append("Note: the runs show different incident types (--types), so some differences "
                     "may come from that.")
    lines.extend(["", "NEW (only in the new run)"])
    lines.extend(f"  + incident {item['incident_id']}: {describe_incident(item)}" for item in added)
    lines.extend(["", "RESOLVED (only in the old run)"])
    lines.extend(f"  - incident {item['incident_id']}: {describe_incident(item)}" for item in resolved)
    lines.extend(["", "RECURRING (in both runs)"])
    for incident, previous in recurring:
        old_ids = ", ".join(str(item["incident_id"]) for item in previous)
        lines.append(f"  = incident {incident['incident_id']} (old {old_ids}): {describe_incident(incident)}")
        lines.append(f"      changes: {describe_changes(incident, previous)}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compare the incidents of two runs")
    parser.add_argument("old", nargs="?", help="Older run: run id, folder or incidents.json")
    parser.add_argument("new", nargs="?", help="Newer run: run id, folder or incidents.json")
    parser.add_argument("--runs-dir", type=Path, default=DEFAULT_RUNS_DIR, help=f"default {DEFAULT_RUNS_DIR}")
    args = parser.parse_args(argv)
    if (args.old is None) != (args.new is None):
        parser.error("give two runs, or none to compare the two newest saved runs")
    try:
        if args.old is None:
            newest = saved_runs.list_runs(args.runs_dir)
            if len(newest) < 2:
                raise ValueError(f"Need at least two saved runs in {args.runs_dir}")
            args.old, args.new = newest[1]["run_id"], newest[0]["run_id"]
        report = build_comparison(load_incidents(args.old, args.runs_dir), load_incidents(args.new, args.runs_dir))
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(report, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
