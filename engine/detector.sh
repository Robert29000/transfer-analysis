#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

check_file() {
    local file=$1 expected=$2 header
    [[ -f "$file" && -r "$file" ]] || die "Cannot read $file"
    header=$(head -n 1 < "$file")
    [[ ${header%$'\r'} == "$expected" ]] || die "Invalid header in $file"
}

[[ $# -eq 5 || $# -eq 9 || $# -eq 10 ]] || die 'Usage: detector.sh <transfers.tsv> <windows.tsv> <large_bytes> <repeated_bytes> <min_count> [split_windows.tsv split_part_bytes split_total_bytes split_min_count [window_evidence.tsv]]'
transfers=$1
windows=$2
large=$3
repeated=$4
minimum=$5

check_file "$transfers" $'id\ttimestamp\tsource\tdestination\tsize_bytes'
check_file "$windows" $'window_id\ttransfer_id'
[[ $large =~ ^[0-9]+$ && $repeated =~ ^[0-9]+$ ]] \
    || die 'Size thresholds must be nonnegative integers'
[[ $minimum =~ ^[1-9][0-9]*$ ]] || die 'Minimum count must be a positive integer'

# Prefix relative paths so awk treats them as filenames.
case $transfers in /*) ;; *) transfers=./$transfers ;; esac
case $windows in /*) ;; *) windows=./$windows ;; esac
inputs=("$transfers" "$windows")
split_part=0
split_total=0
split_minimum=1
if [[ $# -ge 9 ]]; then
    split_windows=$6
    split_part=$7
    split_total=$8
    split_minimum=$9
    check_file "$split_windows" $'window_id\ttransfer_id'
    [[ $split_part =~ ^[1-9][0-9]*$ && $split_total =~ ^[0-9]+$ ]] \
        || die 'Split part limit must be positive and total limit nonnegative'
    [[ $split_minimum =~ ^[1-9][0-9]*$ ]] || die 'Split minimum count must be a positive integer'
    case $split_windows in /*) ;; *) split_windows=./$split_windows ;; esac
    inputs+=("$split_windows")
fi
evidence=""
if [[ $# -eq 10 ]]; then
    evidence=${10}
    [[ -n $evidence ]] || die 'Window evidence path cannot be empty'
    if [[ $evidence -ef $transfers || $evidence -ef $windows || $evidence -ef $split_windows ]]; then
        die 'Window evidence would overwrite a detector input'
    fi
fi

TRANSFER_WINDOW_EVIDENCE="$evidence" awk -F '\t' -v large="$large" -v repeated="$repeated" -v minimum="$minimum" \
    -v split_part="$split_part" -v split_total="$split_total" -v split_minimum="$split_minimum" '
BEGIN {
    OFS = "\t"
    evidence_file = ENVIRON["TRANSFER_WINDOW_EVIDENCE"]
    if (evidence_file != "")
        print "reason", "window_id", "transfer_id" > evidence_file
}

function fail(message) {
    print "Error: " message > "/dev/stderr"
    failed = 1
    exit 1
}

function write_evidence(reason, window, id,    window_id) {
    if (evidence_file != "") {
        window_id = substr(window, index(window, ":") + 1)
        print reason, window_id, id > evidence_file
    }
}

# Accept both LF and CRLF line endings. Skip each file header.
{ sub(/\r$/, "") }
FNR == 1 { input_number++; next }

# First file: load validated transfers and apply Rule 1.
input_number == 1 {
    id = $1
    if (id in size) fail("Duplicate transfer ID: " id)
    ids[++n] = id
    timestamp[id] = $2
    source[id] = $3
    destination[id] = $4
    size[id] = $5 + 0

    if (size[id] >= large + 0)
        large_flag[id] = 1
    next
}

# Window files: count qualifying members for each rule separately.
{
    is_repeated = (input_number == 2)
    window = (is_repeated ? "repeated:" : "split:") $1
    id = $2
    if (!(id in size)) fail("Unknown transfer ID in window: " id)

    pair = source[id] SUBSEP destination[id]
    if ((window in window_pair) && window_pair[window] != pair)
        fail("Window contains different communication pairs: " window)
    window_pair[window] = pair

    if (is_repeated && size[id] > repeated + 0 && !((window, id) in member)) {
        member[window, id] = 1
        window_count[window]++
    } else if (!is_repeated && size[id] > 0 && size[id] < split_part + 0 && !((window, id) in split_member)) {
        split_member[window, id] = 1
        split_count[window]++
        split_bytes[window] += size[id]
    }
}

END {
    if (failed) exit 1

    # Rule 2: flag every qualifying member of a suspicious window.
    for (key in member) {
        split(key, parts, SUBSEP)
        window = parts[1]
        id = parts[2]
        if (window_count[window] >= minimum + 0) {
            repeated_flag[id] = 1
            write_evidence("REPEATED_TRANSFER", window, id)
        }
    }
    for (key in split_member) {
        split(key, parts, SUBSEP)
        window = parts[1]
        id = parts[2]
        if (split_count[window] >= split_minimum + 0 && split_bytes[window] > split_total + 0) {
            split_flag[id] = 1
            write_evidence("SPLIT_TRANSFER", window, id)
        }
    }

    print "id", "timestamp", "source", "destination", "size_bytes", "reasons"
    # Visit each transfer once, preserving all matching reasons.
    for (i = 1; i <= n; i++) {
        id = ids[i]
        reasons = ""
        if (large_flag[id]) reasons = "LARGE_TRANSFER"
        if (repeated_flag[id]) {
            if (reasons != "") reasons = reasons ";"
            reasons = reasons "REPEATED_TRANSFER"
        }
        if (split_flag[id]) {
            if (reasons != "") reasons = reasons ";"
            reasons = reasons "SPLIT_TRANSFER"
        }
        if (reasons != "")
            print id, timestamp[id], source[id], destination[id], \
                sprintf("%.0f", size[id]), reasons
    }
}' "${inputs[@]}"
