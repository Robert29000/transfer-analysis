"""Allowlist and blocklist from an external JSON file (Task 7).

Rules (from Hrach's answer):
- an allowlisted transfer is never flagged;
- a blocklisted transfer is always flagged, with its own reason BLOCKLISTED;
- an entry is an endpoint (one address, as source or destination)
  or a direction (an exact "source -> destination" pair);
- if a transfer is on both lists, the blocklist wins.
"""
import csv
import json
from pathlib import Path

BLOCKLISTED = "BLOCKLISTED"
LIST_NAMES = ("allowlist", "blocklist")
ENTRY_KINDS = ("endpoints", "directions")
SUSPICIOUS_FIELDS = ("id", "timestamp", "source", "destination", "size_bytes", "reasons")


def empty_list():
    return {"endpoints": set(), "directions": set()}


def parse_direction(text):
    """Turn "A -> B" into ("A", "B")."""
    parts = text.split("->")
    if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
        raise ValueError(f'Direction must look like "source -> destination": {text!r}')
    return parts[0].strip(), parts[1].strip()


def load_lists(path):
    """Read the lists file. Missing parts mean empty lists."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"Lists file {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Lists file {path} must hold a JSON object")
    unknown = set(data) - set(LIST_NAMES)
    if unknown:
        raise ValueError(f"Unknown key in lists file: {', '.join(sorted(unknown))}")

    lists = {}
    for name in LIST_NAMES:
        part = data.get(name, {})
        if not isinstance(part, dict) or set(part) - set(ENTRY_KINDS):
            raise ValueError(f'"{name}" may only hold "endpoints" and "directions"')
        entries = empty_list()
        for kind in ENTRY_KINDS:
            values = part.get(kind, [])
            if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
                raise ValueError(f'"{name}.{kind}" must be a list of non-empty strings')
            if kind == "endpoints":
                entries[kind] = {v.strip() for v in values}
            else:
                entries[kind] = {parse_direction(v) for v in values}
        lists[name] = entries
    return lists


def matches(entries, source, destination):
    return (source in entries["endpoints"] or destination in entries["endpoints"]
            or (source, destination) in entries["directions"])


def matching_entries(entries, source, destination):
    """The entries that match this pair: endpoints, and the direction or None."""
    return {"endpoints": sorted({source, destination} & entries["endpoints"]),
            "direction": [source, destination] if (source, destination) in entries["directions"] else None}


def apply_lists(suspicious_rows, records, lists):
    """Return the suspicious rows after the lists are applied.

    Rows keep the detector's order (input order) and format.
    """
    flagged = {int(row["id"]): row for row in suspicious_rows}
    result = []
    for record in records:
        source, destination = record["source"], record["destination"]
        row = flagged.get(record["id"])
        if matches(lists["blocklist"], source, destination):
            reasons = row["reasons"].split(";") if row else []
            if BLOCKLISTED not in reasons:
                reasons.append(BLOCKLISTED)
            result.append({"id": record["id"], "timestamp": record["timestamp"], "source": source,
                           "destination": destination, "size_bytes": record["size_bytes"],
                           "reasons": ";".join(reasons)})
        elif matches(lists["allowlist"], source, destination):
            continue
        elif row is not None:
            result.append(row)
    return result


def write_suspicious(rows, path):
    with open(path, "w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=SUSPICIOUS_FIELDS, delimiter="\t",
                                lineterminator="\n", quoting=csv.QUOTE_NONE, quotechar=None)
        writer.writeheader()
        writer.writerows(rows)
