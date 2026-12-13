"""Remember reported incidents so a rerun does not flag them again (Task 10).

- Reported incidents are kept in a JSON state file between runs.
- An incident is the same as a saved one when it has the same source and
  destination and the time ranges overlap. Row numbers are not used, so this
  also works on a different file.
- New evidence means more transfers, a bigger total size or a new reason.
  Then the incident is UPDATED. Without new evidence it is skipped.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

NEW, UPDATED, SKIPPED = "NEW", "UPDATED", "SKIPPED"
STATE_VERSION = 1


def load_seen(path):
    """Saved incidents; an empty list on the first run (no file yet)."""
    path = Path(path)
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        # Starting over silently would flag every old incident again.
        raise ValueError(f"State file {path} is broken ({exc}); fix it or run with --reset-state") from exc
    if not isinstance(data, dict) or not isinstance(data.get("incidents"), list):
        raise ValueError(f"State file {path} has an unknown format; fix it or run with --reset-state")
    return data["incidents"]


def save_seen(path, incidents):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"version": STATE_VERSION, "incidents": incidents}
    # Write a temporary file first, so a crash never leaves half a state file.
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def to_entry(row, now):
    return {"source": row["source"], "destination": row["destination"],
            "start_time": int(row["start_time"]), "end_time": int(row["end_time"]),
            "transfer_count": int(row["transfer_count"]), "total_bytes": int(row["total_bytes"]),
            "reasons": sorted(row["reasons"].split(";")), "reported_at": now}


def same_incident(entry, old):
    return (entry["source"] == old["source"] and entry["destination"] == old["destination"]
            and entry["start_time"] <= old["end_time"] and old["start_time"] <= entry["end_time"])


def compare(incident_rows, seen):
    """Give each incident a status and build the new state.

    Returns (results, new_seen); results holds (row, status, old_entries).
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    remaining = list(seen)
    kept, results = [], []
    for row in incident_rows:
        entry = to_entry(row, now)
        old_entries = [old for old in remaining if same_incident(entry, old)]
        if not old_entries:
            status = NEW
        else:
            old_count = sum(old["transfer_count"] for old in old_entries)
            old_bytes = sum(old["total_bytes"] for old in old_entries)
            old_reasons = {reason for old in old_entries for reason in old["reasons"]}
            grew = (entry["transfer_count"] > old_count or entry["total_bytes"] > old_bytes
                    or not set(entry["reasons"]) <= old_reasons)
            status = UPDATED if grew else SKIPPED
            remaining = [old for old in remaining if old not in old_entries]
        # Keep the saved version when nothing new was found.
        kept.extend(old_entries if status == SKIPPED else [entry])
        results.append((row, status, old_entries))
    # Saved incidents that did not show up this time stay saved.
    new_seen = sorted(remaining + kept, key=lambda e: (e["source"], e["destination"], e["start_time"]))
    return results, new_seen


def describe(results, path):
    """Report lines for the RERUN section."""
    counts = {status: sum(1 for _, s, _ in results if s == status) for status in (NEW, UPDATED, SKIPPED)}
    lines = ["", "RERUN (incidents reported before are not flagged again)", f"State file: {path}",
             f"New incidents: {counts[NEW]}", f"Updated incidents: {counts[UPDATED]}",
             f"Already reported (skipped): {counts[SKIPPED]}"]
    for row, status, old_entries in results:
        if status == SKIPPED:
            continue
        line = f"  {status} incident {row['incident_id']}: {row['source']} -> {row['destination']}"
        if status == UPDATED:
            added = int(row["transfer_count"]) - sum(old["transfer_count"] for old in old_entries)
            line += f" ({added:+d} transfers since the last report)"
        lines.append(line)
    return lines
