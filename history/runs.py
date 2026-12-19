"""Saved runs, so the interface can list them and open one (Task 8).

Each run of the command line saves one folder in .transfer-analysis/runs/:

    <run id>/
      meta.json        when, which input, which baseline, counts
      report.txt       the text report, as printed
      incidents.json   the incident export (same as --output-dir)

The run id is the UTC time plus a counter, for example 20261219T183005Z-1.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

# Only this shape is accepted, so a run id from a web address can never leave the runs folder.
RUN_ID_PATTERN = re.compile(r"\d{8}T\d{6}Z-\d{1,4}")
RUN_FILES = ("meta.json", "report.txt", "incidents.json")


def check_run_id(run_id):
    if not isinstance(run_id, str) or not RUN_ID_PATTERN.fullmatch(run_id):
        raise ValueError(f"Not a run id: {run_id!r}")
    return run_id


def save_run(directory, input_path, report, incident_report, baseline_name=None):
    """Save one run and return its id."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    # Two runs in the same second get different counters; mkdir fails if the folder exists.
    for counter in range(1, 10000):
        run_id = f"{stamp}-{counter}"
        try:
            (directory / run_id).mkdir()
            break
        except FileExistsError:
            continue
    else:
        raise RuntimeError("Too many runs in one second")

    exported = json.loads(incident_report)
    metadata = exported["metadata"]
    meta = {"run_id": run_id, "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "input": str(input_path),
            "baseline": baseline_name or "built from this input",
            "valid_transfers": metadata["valid_transfers"],
            "suspicious_transfers": metadata["suspicious_transfers"],
            "detected_incidents": metadata["detected_incidents"],
            "shown_incidents": metadata["shown_incidents"]}
    folder = directory / run_id
    (folder / "report.txt").write_text(report, encoding="utf-8")
    (folder / "incidents.json").write_text(incident_report, encoding="utf-8")
    # meta.json last: a folder without it is an unfinished run and is not listed.
    (folder / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return run_id


def list_runs(directory):
    """Saved runs, newest first. Broken or unfinished folders are left out."""
    directory = Path(directory)
    if not directory.is_dir():
        return []
    runs = []
    for folder in directory.iterdir():
        if not RUN_ID_PATTERN.fullmatch(folder.name):
            continue
        try:
            runs.append(json.loads((folder / "meta.json").read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return sorted(runs, key=run_sort_key, reverse=True)


def run_sort_key(meta):
    stamp, counter = meta["run_id"].split("-")
    return stamp, int(counter)


def load_run(directory, run_id):
    """meta, report text and parsed incidents of one run."""
    folder = Path(directory) / check_run_id(run_id)
    try:
        meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
        report = (folder / "report.txt").read_text(encoding="utf-8")
        incidents = json.loads((folder / "incidents.json").read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"No saved run {run_id}") from exc
    return meta, report, incidents


def run_file(directory, run_id, name):
    """Path of one file of a run, for downloads."""
    if name not in RUN_FILES:
        raise ValueError(f"Not a run file: {name!r}")
    path = Path(directory) / check_run_id(run_id) / name
    if not path.is_file():
        raise ValueError(f"No saved run {run_id}")
    return path
