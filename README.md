# Transfer Analysis

A command-line tool written in Python and Bash. Python reads the input
and prints the report; Bash and awk do the counting.

## Requirements

- Python 3.9 or newer (standard library only, nothing to install)
- Bash, awk, sort, grep
- Linux or macOS

## Run

From the project folder:

    bash analyze.sh examples/transfers_sample.csv

or

    python3 -m app.main examples/transfers_sample.csv

The input can be any CSV or TSV file, including one outside the project. Relative
paths are resolved from the folder where you run the command. Quote paths with spaces:

    bash /path/to/transfer-analysis/analyze.sh "/path/to/logs/office transfers.tsv"

Another input file is included for testing:

    bash analyze.sh examples/office_transfers.tsv

Short summary only:

    bash analyze.sh --summary examples/transfers_sample.csv

## Options

    --large-bytes N         default 1000000000
    --repeated-bytes N      default 30000000
    --min-count N           default 3
    --window-seconds N      default 600
    --merge-gap-seconds N   default 600
    --split-part-bytes N    count only positive parts smaller than N; default 30000000
    --split-total-bytes N   split window total must exceed N; default 50000000
    --split-min-count N     minimum parts in a split window; default 10
    --split-window-seconds N split detection window size; default 300
    --types TYPE [TYPE ...] show selected incident types; default all
    --timeline-seconds N    timeline window size; default 600
    --delimiter csv|tsv     override automatic delimiter detection
    --size-unit UNIT        unit for sizes without a unit (B, KB, MB, GB, TB, KIB, MIB, GIB, TIB)
    --output-dir DIR        save all intermediate TSV files, report.txt and incidents.json

- `incidents.json` is the incident export: run metadata (input file, counts,
  configuration) and each incident with its severity (`severity_level` LOW,
  MEDIUM or HIGH and `severity_score` 0-100) and its full transfers (id,
  timestamp, source, destination, size_bytes). Times are Unix seconds; sizes
  are bytes.

Incident types:

- `single_large`: an individual transfer of at least `--large-bytes` (default 1 GB).
- `sustained`: at least `--min-count` transfers, each over `--repeated-bytes`,
  between the same directional pair within `--window-seconds` (default 3 over
  30 MB within 10 minutes). Nearby flagged transfers are merged into one incident.
- `split`: at least `--split-min-count` positive parts, each smaller than
  `--split-part-bytes`, totaling more than `--split-total-bytes` within
  `--split-window-seconds` (default 10 parts under 30 MB totaling over 50 MB
  within 5 minutes).

Split detection uses sliding windows for each directional pair, separately from
the sustained rule. The time boundary is inclusive; the part size and total size
limits are strict. Overlapping matches flag each transfer once. With the default
thresholds, split parts are too small to match the sustained rule.

    bash analyze.sh examples/split_transfers.csv --types split
    bash analyze.sh examples/split_transfers.csv --types split --split-min-count 8 --split-window-seconds 240

An incident keeps every matching type. Choose which incidents appear in the
report and JSON export with:

    bash analyze.sh examples/office_transfers.tsv --types sustained
    bash analyze.sh examples/office_transfers.tsv --types single_large sustained

An incident is shown if any of its types is selected. `Detected incidents` counts
all detections; `Shown incidents` counts the selection. Intermediate TSV files
and the timeline retain all detections.

Rerun options (saved between runs):

    --start-time N          baseline and timeline from transfers at or after N (Unix seconds); default 0, no limit
    --end-time N            baseline and timeline from transfers at or before N (Unix seconds); default 0, no limit
    --refresh               replace the saved values with the ones given now

- Each successful run saves the time range to `.transfer-analysis/rerun_config.json`
  in the current folder. The next run in that folder uses it.
- When a saved range exists, `--start-time` and `--end-time` are used only with
  `--refresh`. An option left out with `--refresh` is saved as 0 (no limit).
- Times must be in the past, and the start must be before the end.
- The range selects the baseline rows and the timeline windows; detection still
  checks every transfer.
- The report shows the range used as `Baseline time range` and in the TIMELINE section.
- The TIMELINE section lists windows fully inside the range, sorted by start time.
  A window is flagged if it holds a suspicious transfer; each flagged window gets
  its own line, and each run of normal windows is folded into one line.
- Timeline windows are built like the detection windows (per pair, sliding), but
  with their own size, `--timeline-seconds`. Changing it changes only the TIMELINE
  section; detection uses `--window-seconds` and `--split-window-seconds`.

Baseline from one day; later runs reuse this range:

    bash analyze.sh examples/transfers_sample.csv --refresh --start-time 1793577600 --end-time 1793664000

Saved baselines:

- Each successful run also saves its baseline table in `.transfer-analysis/baseline-data/`,
  with or without `--output-dir`. A later run with the same transfers and the same
  time range loads that table instead of building it again.
- Different transfers or a different time range get their own baseline file.
- `keys.json` lists the saved baselines. Each key is a SHA-256 of the transfers and
  the time range, and holds `start_time`, `end_time` and the `path` of the table.
- Saved baselines are never removed automatically. Delete `baseline-data/` to build
  them again, for example after changing `engine/baseline.sh`.

## Tests

    bash run_tests.sh

## Project layout

    input CSV/TSV
          |
          v
    parsing/    read and validate rows      -> transfers.tsv
          |
          v
    grouping/   pairs, time windows, config -> windows.tsv, split_windows.tsv
          |
          v
    engine/     Bash + awk: baseline.sh, detector.sh, incidents.sh
          |                                 -> baseline.tsv, suspicious.tsv, incidents.tsv
          v
    app/        command line (main.py) and report (reporter.py)

- `analyze.sh` is the shell entry point; `app/main.py` is the Python entry point.
- `tests/` holds the Bash tests (`test_*.sh`) and Python tests (`test_*.py`).
- `examples/` holds the sample file and small test inputs.
- `.transfer-analysis/` is created in the folder you run from and is not tracked by git:

      .transfer-analysis/
        rerun_config.json       saved time range
        baseline-data/
          keys.json             list of saved baselines
          baseline-<key>.tsv    saved baseline tables, same columns as baseline.tsv

## Files passed between steps

All files are tab-separated, with a header row.

| File | Columns |
|---|---|
| transfers.tsv | id, timestamp, source, destination, size_bytes |
| windows.tsv | window_id, transfer_id |
| split_windows.tsv | window_id, transfer_id (using the split window size) |
| baseline.tsv | scope, source, destination, transfer_count, total_bytes, mean_bytes, median_bytes, min_bytes, max_bytes, transfers_per_hour |
| suspicious.tsv | id, timestamp, source, destination, size_bytes, reasons |
| incidents.tsv | incident_id, source, destination, start_time, end_time, transfer_count, total_bytes, reasons, transfer_ids, types |

- `id` is the row number in the input file (first data row = 1).
- Timestamps are Unix epoch seconds (UTC); sizes are whole bytes.
- Incident `types` are separated by semicolons in TSV and stored as an array in JSON.
- Bash scripts can be run on their own:

      bash engine/baseline.sh transfers.tsv [START_TIME END_TIME]
      bash engine/detector.sh transfers.tsv windows.tsv LARGE_BYTES REPEATED_BYTES MIN_COUNT
      bash engine/detector.sh transfers.tsv windows.tsv LARGE_BYTES REPEATED_BYTES MIN_COUNT split_windows.tsv SPLIT_PART_BYTES SPLIT_TOTAL_BYTES SPLIT_MIN_COUNT
      bash engine/incidents.sh suspicious.tsv MERGE_GAP_SECONDS

- `START_TIME` and `END_TIME` are optional; give both or neither. 0 means no limit.
- The detector accepts the original five arguments; pass all four extra arguments
  to enable split detection when running it directly.

## Keywords

sliding time window, threshold rules, Bash and Python pipeline
