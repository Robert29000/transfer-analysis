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

[[ $# -eq 5 ]] || die 'Usage: detector.sh <transfers.tsv> <windows.tsv> <large_bytes> <repeated_bytes> <min_count>'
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

awk -F '\t' -v large="$large" -v repeated="$repeated" -v minimum="$minimum" '
BEGIN { OFS = "\t" }

function fail(message) {
    print "Error: " message > "/dev/stderr"
    failed = 1
    exit 1
}

# Accept both LF and CRLF line endings. Skip each file header.
{ sub(/\r$/, "") }
FNR == 1 { next }

# First file: load validated transfers and apply Rule 1.
FILENAME == ARGV[1] {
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

# Second file: count qualifying transfers in each sliding window.
{
    window = $1
    id = $2
    if (!(id in size)) fail("Unknown transfer ID in window: " id)

    pair = source[id] SUBSEP destination[id]
    if ((window in window_pair) && window_pair[window] != pair)
        fail("Window contains different communication pairs: " window)
    window_pair[window] = pair

    if (size[id] > repeated + 0 && !((window, id) in member)) {
        member[window, id] = 1
        window_count[window]++
    }
}

END {
    if (failed) exit 1

    # Rule 2: flag every qualifying member of a suspicious window.
    for (key in member) {
        split(key, parts, SUBSEP)
        window = parts[1]
        id = parts[2]
        if (window_count[window] >= minimum + 0)
            repeated_flag[id] = 1
    }

    print "id", "timestamp", "source", "destination", "size_bytes", "reasons"
    # Visit each transfer once, preserving both reasons if necessary.
    for (i = 1; i <= n; i++) {
        id = ids[i]
        reasons = ""
        if (large_flag[id]) reasons = "LARGE_TRANSFER"
        if (repeated_flag[id]) {
            if (reasons != "") reasons = reasons ";"
            reasons = reasons "REPEATED_TRANSFER"
        }
        if (reasons != "")
            print id, timestamp[id], source[id], destination[id], \
                sprintf("%.0f", size[id]), reasons
    }
}' "$transfers" "$windows"
