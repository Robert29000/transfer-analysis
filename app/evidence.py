"""Bundle the records and detector windows that support each incident."""

import csv
import json
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from rules.lists import BLOCKLISTED


def collect_windows(trace_path, records_by_id, reasons_by_id):
    members = defaultdict(list)
    with trace_path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE):
            members[row["reason"], row["window_id"]].append(int(row["transfer_id"]))

    windows = {}
    windows_by_transfer = defaultdict(list)
    for (reason, window_id), ids in sorted(members.items()):
        flagged = [record_id for record_id in ids if reason in reasons_by_id.get(record_id, ())]
        if not flagged:
            continue
        key = f"{reason}:{window_id}"
        records = [records_by_id[record_id] for record_id in ids]
        records.sort(key=lambda record: (record["timestamp"], record["id"]))
        windows[key] = {"reason": reason, "start_time": records[0]["timestamp"],
                        "end_time": records[-1]["timestamp"], "transfer_count": len(records),
                        "total_bytes": sum(record["size_bytes"] for record in records),
                        "transfer_ids": [record["id"] for record in records]}
        for record_id in flagged:
            windows_by_transfer[record_id].append(key)
    return windows, windows_by_transfer


def build_evidence_bundle(input_path, config, records, suspicious, incidents, trace_path, lists):
    records_by_id = {record["id"]: record for record in records}
    reasons_by_id = {int(row["id"]): row["reasons"].split(";") for row in suspicious}
    windows, windows_by_transfer = collect_windows(trace_path, records_by_id, reasons_by_id)

    incident_evidence = []
    for row in incidents:
        source, destination = row["source"], row["destination"]
        ids = [int(record_id) for record_id in row["transfer_ids"].split(",")]
        window_ids = {key for record_id in ids for key in windows_by_transfer.get(record_id, ())}
        reasons = row["reasons"].split(";")
        evidence = {"incident_id": int(row["incident_id"]), "source": source, "destination": destination,
                    "start_time": int(row["start_time"]), "end_time": int(row["end_time"]),
                    "transfer_count": int(row["transfer_count"]), "total_bytes": int(row["total_bytes"]),
                    "types": row["types"].split(";"), "reasons": reasons,
                    "transfer_ids": ids, "window_ids": sorted(window_ids)}
        if BLOCKLISTED in reasons:
            blocklist = lists["blocklist"]
            evidence["blocklist_matches"] = {
                "endpoints": sorted({source, destination} & blocklist["endpoints"]),
                "direction": [source, destination] if (source, destination) in blocklist["directions"] else None,
            }
        incident_evidence.append(evidence)

    included_ids = set(reasons_by_id)
    for window in windows.values():
        included_ids.update(window["transfer_ids"])
    transfers = {str(record_id): {**records_by_id[record_id], "reasons": reasons_by_id.get(record_id, [])}
                 for record_id in sorted(included_ids)}
    return {"version": 1, "input": str(input_path), "config": asdict(config),
            "incidents": incident_evidence, "transfers": transfers, "windows": windows}


def write_evidence_bundle(path, bundle):
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent) as directory:
        draft = Path(directory) / "bundle.json"
        with draft.open("w", encoding="utf-8") as stream:
            json.dump(bundle, stream, indent=2)
            stream.write("\n")
        draft.replace(path)
