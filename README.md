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

Short summary only:

    bash analyze.sh --summary examples/transfers_sample.csv

## Options

    --large-bytes N         default 1000000000
    --repeated-bytes N      default 30000000
    --min-count N           default 3
    --window-seconds N      default 600
    --merge-gap-seconds N   default 600
    --delimiter csv|tsv     override automatic delimiter detection
    --size-unit UNIT        unit for sizes without a unit (B, KB, MB, GB, TB, KIB, MIB, GIB, TIB)
    --output-dir DIR        save all intermediate TSV files and report.txt

## Tests

    bash run_tests.sh

## Project layout

    input CSV/TSV
          |
          v
    parsing/    read and validate rows      -> transfers.tsv
          |
          v
    grouping/   pairs, time windows, config -> windows.tsv
          |
          v
    engine/     Bash + awk: baseline.sh, detector.sh, incidents.sh
          |                                 -> baseline.tsv, suspicious.tsv, incidents.tsv
          v
    app/        command line (main.py) and report (reporter.py)

- `analyze.sh` is the shell entry point; `app/main.py` is the Python entry point.
- `tests/` holds the Bash tests (`test_*.sh`) and Python tests (`test_*.py`).
- `examples/` holds the sample file and small test inputs.

## Files passed between steps

All files are tab-separated, with a header row.

| File | Columns |
|---|---|
| transfers.tsv | id, timestamp, source, destination, size_bytes |
| windows.tsv | window_id, transfer_id |
| baseline.tsv | scope, source, destination, transfer_count, total_bytes, mean_bytes, median_bytes, min_bytes, max_bytes, transfers_per_hour |
| suspicious.tsv | id, timestamp, source, destination, size_bytes, reasons |
| incidents.tsv | incident_id, source, destination, start_time, end_time, transfer_count, total_bytes, reasons, transfer_ids |

- `id` is the row number in the input file (first data row = 1).
- Timestamps are Unix epoch seconds (UTC); sizes are whole bytes.
- Bash scripts can be run on their own:

      bash engine/baseline.sh transfers.tsv
      bash engine/detector.sh transfers.tsv windows.tsv LARGE_BYTES REPEATED_BYTES MIN_COUNT
      bash engine/incidents.sh suspicious.tsv MERGE_GAP_SECONDS

## Keywords

sliding time window, threshold rules, Bash and Python pipeline
