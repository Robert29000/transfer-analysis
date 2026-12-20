"""Application entry point; run with python3 -m app.main or bash analyze.sh."""
import argparse
import csv
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import json

from parsing.parser import parse_transfers, write_transfers
from parsing.validator import UNITS
from grouping.config import Config, INCIDENT_TYPES
from grouping.window import write_windows
from .reporter import read_tsv, build_report, build_incident_report
from .investigation import investigate_incidents
from .severity import assign_severity
from .evidence import build_evidence_bundle, write_evidence_bundle
from .clustering import cluster_incidents
from .recurrence import find_repeat_patterns
from rules.lists import load_lists, apply_lists, write_suspicious
from rerun import seen as seen_incidents
from baselines import named as named_baselines
from history import runs as saved_runs

ROOT = Path(__file__).resolve().parents[1]

TOOL_WORKING_DIR = Path(".transfer-analysis")
CONFIG_FILE = Path("rerun_config.json")
CONFIG_FILE_PATH = TOOL_WORKING_DIR / CONFIG_FILE

BASELINE_DIR = TOOL_WORKING_DIR / "baseline-data"
BASELINE_KEYS_PATH = BASELINE_DIR / "keys.json"

SEEN_INCIDENTS_PATH = TOOL_WORKING_DIR / "seen_incidents.json"
REPORT_FILES = ("transfers.tsv", "windows.tsv", "split_windows.tsv", "baseline.tsv",
                "suspicious.tsv", "incidents.tsv", "report.txt", "incidents.json")
RUNS_DIR = TOOL_WORKING_DIR / "runs"


def get_saved_config():
    if CONFIG_FILE_PATH.exists():
        with open(CONFIG_FILE_PATH, "r", encoding="utf-8") as file:
            return json.load(file)

    return None


def save_rerun_options(saved_config):
    with open(CONFIG_FILE_PATH, "w", encoding="utf-8") as file:
        json.dump(saved_config, file)
    


def get_rerun_options(args):
    saved_config = get_saved_config()

    current_start_time = args.start_time
    current_end_time = args.end_time
    
    if args.refresh:
        if saved_config is None:
            saved_config = {
                'start_time': current_start_time,
                'end_time': current_end_time
            }
        else:
            saved_config['start_time'] = current_start_time
            saved_config['end_time'] = current_end_time

        return saved_config
    else:
        if saved_config is None:
            saved_config = {
                'start_time': current_start_time,
                'end_time': current_end_time
            }

        return saved_config

def run_script(name, arguments, output):
    with open(output, "w", encoding="utf-8", newline="") as stream:
        result = subprocess.run(["bash", str(ROOT / "engine" / name), *map(str, arguments)],
                                stdout=stream, stderr=subprocess.PIPE, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"{name} failed ({result.returncode}): {result.stderr.strip()}")


def get_baseline_key(transfers, config):
    """Same transfers and same time range give the same key."""
    transfers_hash = hashlib.sha256(transfers.read_bytes()).hexdigest()
    return hashlib.sha256(f"{transfers_hash}:{config.start_time}:{config.end_time}".encode()).hexdigest()


def get_baseline_keys():
    try:
        return json.loads(BASELINE_KEYS_PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        # A missing or broken keys file only means that nothing can be reused.
        return {}


def get_baseline(key, transfers, config, output):
    """Write the baseline table to output: the saved one if the key is known, otherwise a new one."""
    saved = get_baseline_keys().get(key)
    if saved is not None and Path(saved["path"]).is_file():
        shutil.copyfile(saved["path"], output)
    else:
        run_script("baseline.sh", [transfers, config.start_time, config.end_time], output)


def save_baseline(key, config, baseline):
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    path = BASELINE_DIR / f"baseline-{key}.tsv"
    # Write the table first, so a saved key never points to an unfinished file.
    shutil.copyfile(baseline, path)
    keys = get_baseline_keys()
    keys[key] = {"start_time": config.start_time, "end_time": config.end_time, "path": str(path)}
    BASELINE_KEYS_PATH.write_text(json.dumps(keys, indent=2) + "\n", encoding="utf-8")


def resolve_evidence_path(path, input_path, output_dir, lists_path, state_file):
    path = Path(path).expanduser().resolve()
    protected = [input_path, lists_path, CONFIG_FILE_PATH, TOOL_WORKING_DIR]
    if state_file is not None:
        state = Path(state_file)
        protected.extend((state, state.with_name(state.name + ".tmp")))
    if output_dir is not None:
        directory = Path(output_dir)
        protected.append(directory)
        protected.extend(directory / name for name in REPORT_FILES)
    if ((path.exists() and not path.is_file()) or path.is_relative_to(BASELINE_DIR.resolve())
            or any(Path(other).resolve().is_relative_to(path) for other in protected if other is not None)):
        raise ValueError(f"Evidence bundle needs a separate file path: {path}")
    return path


def analyze(input_path, config, delimiter=None, size_unit=None, output_dir=None, lists_path=None,
            state_file=None, *, investigate=False, evidence_bundle=None, reset_state=False,
            use_baseline=None, save_baseline_as=None, baseline_dir=BASELINE_DIR, runs_dir=None):
    input_path = Path(input_path).expanduser().resolve()
    if not input_path.is_file():
        raise ValueError(f"Input is not a file: {input_path}")
    if evidence_bundle is not None:
        evidence_bundle = resolve_evidence_path(evidence_bundle, input_path, output_dir, lists_path, state_file)
    # Task 1: check the names first, so a wrong name stops the run before any work.
    used_baseline = named_baselines.get_named(baseline_dir, use_baseline) if use_baseline is not None else None
    if save_baseline_as is not None:
        named_baselines.check_name(save_baseline_as)
    # Read the lists and the state first, so a broken file stops the run early.
    lists = load_lists(lists_path) if lists_path is not None else None
    seen = None
    if state_file is not None:
        seen = [] if reset_state else seen_incidents.load_seen(state_file)
    records, stats = parse_transfers(input_path, delimiter, size_unit)

    with tempfile.TemporaryDirectory(prefix="transfer-analysis-") as directory:
        work = Path(directory)

        transfers = work / "transfers.tsv"
        windows = work / "windows.tsv"
        split_windows = work / "split_windows.tsv"
        baseline = work / "baseline.tsv"
        suspicious = work / "suspicious.tsv"
        incidents = work / "incidents.tsv"

        write_transfers(records, transfers)
        write_windows(records, windows, config.window_seconds)
        write_windows(records, split_windows, config.split_window_seconds)

        baseline_key = get_baseline_key(transfers, config)
        if use_baseline is not None:
            # Task 1: compare this input with a saved baseline instead of its own.
            used_baseline = named_baselines.copy_named(baseline_dir, use_baseline, baseline)
        else:
            get_baseline(baseline_key, transfers, config, baseline)
        detector_args = [transfers, windows, config.large_bytes, config.repeated_bytes, config.min_count,
                         split_windows, config.split_part_bytes, config.split_total_bytes, config.split_min_count]
        window_trace = work / "window_evidence.tsv"
        if evidence_bundle is not None:
            detector_args.append(window_trace)
        run_script("detector.sh", detector_args, suspicious)
        if lists is not None:
            write_suspicious(apply_lists(read_tsv(suspicious), records, lists), suspicious)
        run_script("incidents.sh", [suspicious, config.merge_gap_seconds], incidents)

        suspicious_rows, incident_rows = read_tsv(suspicious), read_tsv(incidents)
        repeat_patterns = find_repeat_patterns(records, suspicious_rows, config.merge_gap_seconds)

        # Task 4: Assign severity scores.
        incident_rows = assign_severity(incident_rows)

        # Task 5: Group similar incidents into clusters.
        incident_rows = cluster_incidents(incident_rows)


        reported_rows, rerun_lines = incident_rows, None
        if seen is not None:
            results, new_seen = seen_incidents.compare(incident_rows, seen)
            # Only new incidents and incidents with new evidence are flagged.
            reported_rows = [row for row, status, _ in results if status != seen_incidents.SKIPPED]
            rerun_lines = seen_incidents.describe(results, state_file)
        baseline_lines = (named_baselines.describe_used(use_baseline, used_baseline)
                          if used_baseline is not None else None)
        report = build_report(input_path, stats, config, read_tsv(baseline), suspicious_rows, reported_rows, records,
                              rerun_lines, repeat_patterns, baseline_lines, lists)

        if investigate:
            investigate_incidents(incident_rows, records)
        incident_report = build_incident_report(input_path, stats, config, records, suspicious_rows, incident_rows, repeat_patterns)

        if output_dir is not None:
            output_dir = Path(output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)

            # Never overwrite the raw input, even if it uses a canonical filename.
            if any((output_dir / name).resolve() == input_path for name in REPORT_FILES):
                raise ValueError("Output directory would overwrite the input file")


            for file in (transfers, windows, split_windows, baseline, suspicious, incidents):
                shutil.copyfile(file, output_dir / file.name)
            (output_dir / "report.txt").write_text(report, encoding="utf-8")
            (output_dir / "incidents.json").write_text(incident_report, encoding="utf-8")

        if evidence_bundle is not None:
            bundle = build_evidence_bundle(input_path, config, records, suspicious_rows, incident_rows,
                                           window_trace, lists)
            write_evidence_bundle(evidence_bundle, bundle)

        if use_baseline is None:
            # A chosen baseline was not built from these transfers, so it is not saved under their key.
            save_baseline(baseline_key, config, baseline)
        if save_baseline_as is not None:
            replaced = named_baselines.save_named(baseline_dir, save_baseline_as, baseline, config, input_path)
            report += f"Baseline saved as '{save_baseline_as}'{' (replaced the older one)' if replaced else ''}\n"
        if seen is not None:
            seen_incidents.save_seen(state_file, new_seen)
        if runs_dir is not None:
            # Task 8: keep the run so the interface (python3 -m app.ui) can open it.
            run_id = saved_runs.save_run(runs_dir, input_path, report, incident_report, use_baseline)
            report += f"Run saved as {run_id}; open it with: bash ui.sh\n"
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze transfer records in CSV/TSV files")
    parser.add_argument("input", type=Path, metavar="FILE", nargs="?",
                        help="CSV/TSV file path (relative or absolute); not needed with --list-baselines")
    parser.add_argument("--large-bytes", type=int, default=1_000_000_000)
    parser.add_argument("--repeated-bytes", type=int, default=30_000_000)
    parser.add_argument("--min-count", type=int, default=3)
    parser.add_argument("--window-seconds", type=int, default=600)
    parser.add_argument("--merge-gap-seconds", type=int, default=600)
    parser.add_argument("--split-part-bytes", type=int, default=30_000_000, help="Exclusive upper size limit for a split part")
    parser.add_argument("--split-total-bytes", type=int, default=50_000_000, help="Split window must exceed this total size")
    parser.add_argument("--split-min-count", type=int, default=10, help="Minimum parts in a split window")
    parser.add_argument("--split-window-seconds", type=int, default=300, help="Split detection window size")
    parser.add_argument("--types", nargs="+", choices=INCIDENT_TYPES, default=INCIDENT_TYPES,
                        help="Incident types to show (default: all)")
    parser.add_argument("--timeline-seconds", type=int, default=600, help="Timeline window size in seconds (default: 600)")
    parser.add_argument("--delimiter", choices=["csv", "tsv"], help="Override automatic delimiter detection")
    parser.add_argument("--size-unit", type=str.upper, choices=sorted(UNITS), help="Unit for unlabeled numeric sizes")
    parser.add_argument("--output-dir", type=Path, help="Save all intermediate TSVs and report (may contain private data)")

    parser.add_argument(
        "--investigate",
        action="store_true",
        help="Interactively inspect detected incidents",
    )
    parser.add_argument("--evidence-bundle", type=Path, metavar="FILE", help="Save incident evidence as JSON")

    rerun_args = parser.add_argument_group(
        "rerun options",
        "Optional. Rerun the analysis with saved options from previous analyses.")
    rerun_args.add_argument("--start-time", type=int, default=0, help="Baseline and timeline from transfers at or after the start timestamp (Unix timestamp)")
    rerun_args.add_argument("--end-time", type=int, default=0, help="Baseline and timeline from transfers at or before the end timestamp (Unix timestamp)")


    parser.add_argument("--refresh", action="store_true", help="Replace saved rerun options with the values given now (omitted ones are cleared)")
    parser.add_argument("--lists", type=Path, help="JSON file with an allowlist and a blocklist (endpoints or directions)")
    parser.add_argument("--state-file", type=Path, default=SEEN_INCIDENTS_PATH,
                        help=f"Where reported incidents are kept between runs (default: {SEEN_INCIDENTS_PATH})")
    parser.add_argument("--reset-state", action="store_true", help="Forget reported incidents and flag everything again")

    baseline_args = parser.add_argument_group("saved baselines (Task 1)")
    baseline_args.add_argument("--baseline", metavar="NAME", help="Use the saved baseline NAME instead of building one")
    baseline_args.add_argument("--save-baseline", metavar="NAME", help="Save this run's baseline under NAME")
    baseline_args.add_argument("--list-baselines", action="store_true", help="List saved baselines and stop")
    baseline_args.add_argument("--delete-baseline", metavar="NAME", help="Delete the saved baseline NAME and stop")
    parser.add_argument("--no-save-run", action="store_true",
                        help="Do not keep this run for the interface (python3 -m app.ui)")

    args = parser.parse_args(argv)
    if args.list_baselines or args.delete_baseline:
        try:
            if args.delete_baseline:
                named_baselines.delete_named(BASELINE_DIR, args.delete_baseline)
                print(f"Deleted baseline '{args.delete_baseline}'")
            else:
                print("\n".join(named_baselines.describe_names(BASELINE_DIR)))
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        return 0
    if args.input is None:
        parser.error("the input FILE is required")
    if args.baseline is not None and args.save_baseline is not None:
        parser.error("--baseline and --save-baseline cannot be used together: a saved baseline is already saved")
    try:
        rerun_options = get_rerun_options(args)

        config = Config(large_bytes=args.large_bytes, repeated_bytes=args.repeated_bytes,
                        min_count=args.min_count, window_seconds=args.window_seconds,
                        merge_gap_seconds=args.merge_gap_seconds, start_time=rerun_options['start_time'],
                        end_time=rerun_options['end_time'], timeline_seconds=args.timeline_seconds,
                        incident_types=tuple(args.types), split_part_bytes=args.split_part_bytes,
                        split_total_bytes=args.split_total_bytes, split_min_count=args.split_min_count,
                        split_window_seconds=args.split_window_seconds)
        TOOL_WORKING_DIR.mkdir(exist_ok=True)
        report = analyze(args.input, config, {"csv": ",", "tsv": "\t", None: None}[args.delimiter], args.size_unit, args.output_dir,
                         args.lists, args.state_file,investigate=args.investigate, evidence_bundle=args.evidence_bundle, reset_state=args.reset_state, use_baseline=args.baseline, save_baseline_as=args.save_baseline,
                         runs_dir=None if args.no_save_run else RUNS_DIR)

        save_rerun_options(rerun_options)
    except (OSError, ValueError, RuntimeError, csv.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(report, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
