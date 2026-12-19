"""Named baselines: keep several saved baselines and choose one for a run (Task 1).

- A run builds its baseline from the input file (engine/baseline.sh), as before.
- --save-baseline NAME keeps that baseline under a name, for example "december"
  or "office-normal". Saving under a name that exists replaces it.
- --baseline NAME makes a run use the saved table instead of building a new one,
  so a new file can be compared with the normal behavior of an older file.
- names.json lists the named baselines. Each entry keeps the table path, the time
  range it was built from, the input file, the time it was saved and its row count.
- The automatic, unnamed baselines in keys.json are separate and stay as they are.
"""
import csv
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

NAMES_FILE = "names.json"
NAMES_VERSION = 1
# Letters, digits, dot, dash and underscore only: the name becomes part of a file name.
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
BASELINE_COLUMNS = ["scope", "source", "destination", "transfer_count", "total_bytes", "mean_bytes",
                    "median_bytes", "min_bytes", "max_bytes", "transfers_per_hour"]


def check_name(name):
    if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
        raise ValueError(f"Baseline name {name!r} is not valid: use 1-64 letters, digits, '.', '-' or '_', "
                         "starting with a letter or digit")
    return name


def load_names(directory):
    """Named baselines as a dict; empty when nothing was saved yet."""
    path = Path(directory) / NAMES_FILE
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        # Unlike keys.json, this file is written by the user's choices, so never drop it silently.
        raise ValueError(f"Baseline list {path} is broken ({exc}); fix or delete it") from exc
    if not isinstance(data, dict) or not isinstance(data.get("baselines"), dict):
        raise ValueError(f"Baseline list {path} has an unknown format; fix or delete it")
    return data["baselines"]


def write_names(directory, names):
    path = Path(directory) / NAMES_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    # Write a temporary file first, so a crash never leaves half a list.
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps({"version": NAMES_VERSION, "baselines": names}, indent=2, sort_keys=True) + "\n",
                         encoding="utf-8")
    temporary.replace(path)


def count_rows(table):
    with open(table, encoding="utf-8", newline="") as stream:
        return sum(1 for _ in stream) - 1


def save_named(directory, name, table, config, input_path):
    """Save the baseline table under a name. Returns True if an older one was replaced."""
    check_name(name)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    names = load_names(directory)
    path = directory / f"named-{name}.tsv"
    # Copy the table first, so the list never points to an unfinished file.
    shutil.copyfile(table, path)
    replaced = name in names
    names[name] = {"path": str(path), "start_time": config.start_time, "end_time": config.end_time,
                   "input": str(input_path), "rows": count_rows(path),
                   "saved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    write_names(directory, names)
    return replaced


def get_named(directory, name):
    """The entry of a saved baseline; stops the run if it is missing or damaged."""
    check_name(name)
    names = load_names(directory)
    if name not in names:
        known = ", ".join(sorted(names)) or "none saved yet"
        raise ValueError(f"No saved baseline named {name!r} (saved: {known})")
    entry = names[name]
    path = Path(entry["path"])
    if not path.is_file():
        raise ValueError(f"Saved baseline {name!r} has no table file at {path}; save it again")
    with open(path, encoding="utf-8", newline="") as stream:
        header = next(csv.reader(stream, delimiter="\t"), [])
    if header != BASELINE_COLUMNS:
        raise ValueError(f"Saved baseline {name!r} at {path} is not a baseline table")
    return entry


def copy_named(directory, name, output):
    """Write the saved table to output, in place of a newly built baseline."""
    entry = get_named(directory, name)
    shutil.copyfile(entry["path"], output)
    return entry


def delete_named(directory, name):
    check_name(name)
    names = load_names(directory)
    if name not in names:
        raise ValueError(f"No saved baseline named {name!r}")
    entry = names.pop(name)
    write_names(directory, names)
    Path(entry["path"]).unlink(missing_ok=True)


def describe_names(directory):
    """Lines for --list-baselines."""
    names = load_names(directory)
    if not names:
        return ["No named baselines. Save one with --save-baseline NAME."]
    lines = [f"Named baselines ({len(names)}):"]
    for name in sorted(names):
        entry = names[name]
        lines.append(f"  {name}: {entry['rows']} rows, time range {describe_times(entry)}, "
                     f"from {entry['input']}, saved {entry['saved_at']}")
    return lines


def describe_times(entry):
    if not entry["start_time"] and not entry["end_time"]:
        return "all records"
    return f"{entry['start_time'] or 'first record'} to {entry['end_time'] or 'last record'} (Unix seconds)"


def describe_used(name, entry):
    """Report lines for the BASELINE section when a saved baseline was chosen."""
    return [f"Baseline used: saved baseline '{name}' (not built from this input)",
            f"Baseline built from: {entry['input']}",
            f"Baseline time range: {describe_times(entry)}",
            f"Baseline saved at: {entry['saved_at']}"]
