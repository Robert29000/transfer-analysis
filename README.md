# Transfer Analysis

A command-line tool written in Python and Bash. Python reads the input
and prints the report; Bash and awk do the counting.

## About

Transfer Analysis is an analyzer for network transfer logs. Its purpose is to
detect possible data theft from company servers or an internal network.

It looks for three patterns: large single transfers, repeated transfers within
a sliding time window, and large transfers split into small parts. Related
transfers are grouped into incidents. Each incident is compared with a baseline
of normal behavior, given a severity and explained.

The tool does not prove a breach: legitimate activity, such as backups, can
match the same patterns. A security analyst makes the final decision.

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
    --evidence-bundle FILE  save the supporting transfers and detector windows as JSON
    --investigate           choose incidents and see their details before the report (Task 4)
    --lists FILE            JSON file with an allowlist and a blocklist (see below)
    --state-file FILE       where reported incidents are kept between runs;
                            default .transfer-analysis/seen_incidents.json
    --reset-state           forget reported incidents and flag everything again
    --baseline NAME         use the saved baseline NAME instead of building one (Task 1)
    --save-baseline NAME    save this run's baseline under NAME (Task 1)
    --list-baselines        list the saved baselines and stop (no input file needed)
    --delete-baseline NAME  delete the saved baseline NAME and stop
    --no-save-run           do not keep this run for the interface (Task 8)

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
- `blocklisted`: a transfer on the blocklist from `--lists` (see "Allowlist and
  blocklist" below).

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

## Evidence bundle

    bash analyze.sh examples/transfers_sample.csv --evidence-bundle output/evidence.json

The bundle records the settings and supporting data for every incident detected
in the current input, including ones previously reported or hidden by `--types`.
Every `transfer_ids` entry points to a normalized input row in `transfers`, with
its rule codes and original row ID. `window_ids` link to the exact sustained and
split matches, including all qualifying rows even if the merge gap divided them
into separate incidents. A blocklisted incident includes the matching list entries.

Use `--evidence-bundle` on its own or with `--output-dir`. The bundle contains
only incident rows and their supporting data. It replaces an earlier bundle at
the same path.

## Allowlist and blocklist

Give a JSON file with `--lists`:

    bash analyze.sh examples/mixed.csv --lists examples/lists.json

The file looks like this (`examples/lists.json`):

    {
      "allowlist": {"endpoints": ["backup.internal"], "directions": ["A -> B"]},
      "blocklist": {"endpoints": ["203.0.113.66"], "directions": ["A -> C"]}
    }

- An endpoint is one address. It matches when it is the source or the destination.
- A direction is one exact pair, written as `"source -> destination"`. `"A -> B"` does not match `B -> A`.
- A transfer on the allowlist is never flagged.
- A transfer on the blocklist is always flagged, with the reason `BLOCKLISTED`.
  If another rule flagged it too, it keeps that reason as well. Its incident gets
  the type `blocklisted`, so `--types blocklisted` shows only these incidents.
- If a transfer is on both lists, the blocklist wins.
- Both lists and both kinds of entry are optional. A wrong file stops the run with an error.
- The lists change `suspicious.tsv`, so the incidents and the timeline follow them.

## Repeated activity

The report groups transfers by direction and starts a new burst when the gap
between transfers exceeds `--merge-gap-seconds`. It lists directions with at
least two bursts. A burst looks routine when another burst starts about one day
or one week away (within 30 minutes, using UTC) and none of its transfers was
flagged. Irregular timing or a flagged transfer makes a burst look suspicious.

These labels describe activity across the input file. Incident rules, type filters,
and rerun tracking still apply to the incident list. With `--output-dir`, the same
breakdown is saved under `repeat_patterns` in `incidents.json`.

## Task 1: several saved baselines

The baseline is the normal behavior of the data: count, total, mean, median,
min, max and transfers per hour, overall and for each directional pair. A run
builds it from its own input, as before. Task 1 lets you keep several of them
under names and choose one for a run, so a new file can be compared with the
normal behavior of another file or another period.

    bash analyze.sh examples/normal.csv --save-baseline office-normal
    bash analyze.sh examples/mixed.csv --baseline office-normal
    bash analyze.sh --list-baselines
    bash analyze.sh --delete-baseline office-normal

- Names use 1-64 letters, digits, `.`, `-` or `_` and start with a letter or digit,
  because the name becomes part of a file name (`../x` is refused).
- Saving under a name that exists replaces it; the report says so.
- With `--baseline`, the BASELINE section says which saved baseline was used, which
  file and time range it came from and when it was saved.
- A chosen baseline changes only the BASELINE section (the comparison values).
  Detection uses its own thresholds, so the incidents stay the same. The TIMELINE
  still uses the run's own time range (`--start-time`, `--end-time`).
- A chosen baseline is not saved again under the key of the new input, because it
  was not built from that input.
- `--baseline` and `--save-baseline` cannot be used together: the chosen baseline
  is already saved.
- An unknown name, a missing or damaged table, or a broken `names.json` stops the run
  with an error, instead of quietly building a different baseline.
- Named baselines are kept in `.transfer-analysis/baseline-data/names.json` and
  `named-<NAME>.tsv`, next to the automatic ones (`keys.json`), which work as before.

## Task 2: compare two runs

Compare the incidents of an older and a newer run, for example a file and a copy of
it with some rows changed:

    cp examples/mixed.csv /tmp/copy.csv
    bash analyze.sh /tmp/copy.csv
    echo "2026-12-03T10:09:00Z,A,B,70 MB" >> /tmp/copy.csv
    bash analyze.sh /tmp/copy.csv
    python3 -m app.compare                         # the two newest saved runs
    python3 -m app.compare OLD_RUN_ID NEW_RUN_ID

- OLD and NEW can each be a saved run id (Task 8), a run folder or `--output-dir`
  folder, or an `incidents.json` file.
- `NEW`: only in the new run. `RESOLVED`: only in the old run. `RECURRING`: in both,
  with what changed (transfers, size, severity, new reasons).
- Two incidents are the same when they have the same source and destination and their
  time ranges overlap, as in reruns (Task 10). Incident ids and row numbers are not used.
- It compares the full incident list in `incidents.json`, so incidents skipped by the
  rerun state are still compared.

## Task 3: why an incident was flagged

Every incident in the report has an `EVIDENCE AND BASELINE COMPARISON` part in JSON.
No option is needed:

    bash analyze.sh examples/mixed.csv
    bash analyze.sh examples/mixed.csv --reset-state --lists examples/lists.json

`explanations` has one entry for each reason, with the rule and the values that matched it:

| Reason | What is shown |
|---|---|
| `LARGE_TRANSFER` | the size threshold and each transfer that reached it |
| `REPEATED_TRANSFER` | the size, count and time limits, and the windows that met them |
| `SPLIT_TRANSFER` | the part size, count, total and time limits, and the windows that met them |
| `BLOCKLISTED` | the flagged transfers and the blocklist entries that matched (`blocklist_matches`) |

- `baseline_comparison` shows the baseline values of the same directional pair (count,
  total, mean, median, min, max, transfers per hour) next to the incident. They are
  context only: detection uses the thresholds, not the baseline.
- With `--baseline NAME` the values come from that saved baseline. If it does not have
  the pair, `pair_baseline` is left out.
- The report explains only new and updated incidents (see Task 10). Use `--reset-state`
  to see all of them again.

## Task 4: investigation mode

    bash analyze.sh examples/transfers_sample.csv --investigate

The tool lists the incidents and asks for a number. It then prints the details of that
incident: endpoints, start and end time (Unix seconds), duration, transfer count, total
bytes, reasons, severity level and score, and every transfer in it. Choose another number
to continue, or `q` to leave; the normal report is printed after that.

The list holds every incident detected in the file, including ones already reported or
hidden by `--types`.

## Task 7: combine several runs

Merge the results of two or more runs into one report without duplicate incidents:

    python3 -m app.combine RUN_ID_1 RUN_ID_2
    python3 -m app.combine RUN_ID_1 out/ other/incidents.json --json combined.json

- Each RUN can be a saved run id (Task 8), a run folder or `--output-dir` folder, or an
  `incidents.json` file, as in Task 2.
- Incidents are the same when they have the same source and destination and their time
  ranges overlap. Matches chain, so A = B and B = C give one incident.
- A combined incident covers the whole time range. Its transfers are deduplicated by
  time, endpoints and size (row ids change between files), its reasons are joined, and
  it keeps the highest severity. `Found in` shows which runs and incident ids it came from.
- The report shows how many incidents all runs had, how many are left and how many
  duplicates were removed. `--json FILE` also saves the combined incidents with their transfers.

## Task 8: the interface

Every successful run is saved in `.transfer-analysis/runs/<run id>/` (`meta.json`,
`report.txt`, `incidents.json`), unless you give `--no-save-run`. The last line of the
report shows the run id. Open the interface from the same folder:

    bash ui.sh                    # or: python3 -m app.ui
    bash ui.sh --port 9000 --no-browser

It opens http://127.0.0.1:8765 in the browser (Ctrl+C in the terminal stops it).

- Home page: all saved runs, newest first, with the input, baseline and counts. Click a run to select it.
- Run page: the incident timeline (one bar per incident on a shared time axis, colored by
  severity; hover for details, click to jump to the incident), the incident table with each
  incident's transfers, and the full text report with its TIMELINE section.
- `Download report.txt` and `Download incidents.json` download the files; `Save to folder`
  copies both to `saved-reports/<run id>/` (change it with `--save-dir`).
- Standard library only (`http.server`), nothing to install.
- Security: it listens on 127.0.0.1 only, so other computers cannot open it; all values from
  the data (file names, endpoints) are HTML-escaped; a run id must match
  `YYYYMMDDTHHMMSSZ-N`, so a web address cannot reach files outside the runs folder.

## Task 10: how reruns work

The tool can be run again and again on the same file, or on a bigger copy of it,
without flagging the same incident twice.

- Reported incidents are saved in a separate JSON file. By default it is
  `.transfer-analysis/seen_incidents.json`, next to the saved baselines. You can change
  it with `--state-file`. It is not part of the Task 8 report, because that report is
  made again on every run.
- Two incidents are the same if they have the same source and destination and their
  time ranges overlap. Row numbers are not used, so this also works with a different file.
- An old incident is shown again only if there is new evidence: more transfers, a bigger
  total size, or a new reason. Then it is marked `UPDATED`, not `NEW`.
- Incidents that did not change are skipped. The RERUN part of the report shows how many,
  as `Already reported (skipped): N`. `Detected incidents` then counts only the flagged ones.
- If the state file does not exist, it is the first run: everything is `NEW` and the file
  is created. If the file is broken, the run stops, so old incidents are not flagged
  again by mistake. `--reset-state` starts over.
- Incidents from earlier runs that are not in the current file stay saved.
- The full list of incidents is still in `incidents.tsv` and `incidents.json` (`--output-dir`).

Test it the way the task says, on a copy of a file:

    cp examples/mixed.csv /tmp/copy.csv
    bash analyze.sh --summary /tmp/copy.csv     # New incidents: 2
    bash analyze.sh --summary /tmp/copy.csv     # Already reported (skipped): 2
    echo "2026-12-03T10:09:00Z,A,B,70 MB" >> /tmp/copy.csv
    bash analyze.sh --summary /tmp/copy.csv     # Updated incidents: 1

## Tests

    bash run_tests.sh

- `tests/test_named_baselines.py` (Task 1): name checks, save, replace, list, delete,
  using a saved baseline, and stopping on an unknown or damaged one.
- `tests/test_explanations.py` (Task 3): the thresholds and matching values shown for each reason.
- `tests/test_investigation.py` (Task 4): choosing an incident, its details, and wrong input.
- `tests/test_ui.py` (Task 8): saved runs, the timeline, downloads, saving to a folder,
  and web addresses that try to leave the runs folder.
- `tests/test_samples.py` (Task 9): scenario tests on the stored samples: baseline values
  and time range, windowing and grouping on the 410-row sample, and severity scores.
- `tests/test_compare_combine.py` (Task 9): unit and scenario tests for comparing (Task 2)
  and combining (Task 7) runs, on `examples/mixed.csv` and its changed copy
  `examples/mixed_changed.csv`.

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
    rules/      allowlist and blocklist, applied to suspicious.tsv
    rerun/      marks each incident NEW, UPDATED or skipped
          |
          v
    baselines/  named baselines: save, choose, list, delete (Task 1)
    history/    saved runs (Task 8)
    app/        command line (main.py), report (reporter.py), interface (ui.py),
                run comparison (compare.py, Task 2), combined report (combine.py, Task 7),
                explanations (explanations.py, Task 3), investigation mode (investigation.py, Task 4)

- `analyze.sh` is the shell entry point; `app/main.py` is the Python entry point;
  `ui.sh` (`app/ui.py`) opens the interface.
- `tests/` holds the Bash tests (`test_*.sh`) and Python tests (`test_*.py`).
- `examples/` holds the sample file and small test inputs.
- `.transfer-analysis/` is created in the folder you run from and is not tracked by git:

      .transfer-analysis/
        rerun_config.json       saved time range
        seen_incidents.json     reported incidents (Task 10)
        runs/<run id>/          meta.json, report.txt, incidents.json (Task 8)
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
