#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

[[ $# -eq 2 ]] || die 'Usage: incidents.sh <suspicious.tsv> <merge_gap_seconds>'
input=$1
gap=$2
[[ -f "$input" && -r "$input" ]] || die "Cannot read $input"
[[ $gap =~ ^[0-9]+$ ]] || die 'Merge gap must be a nonnegative integer'
header=$(head -n 1 < "$input")
[[ ${header%$'\r'} == $'id\ttimestamp\tsource\tdestination\tsize_bytes\treasons' ]] \
    || die 'Invalid suspicious.tsv header'

# Sort suspicious records by source, destination, then timestamp.
awk 'NR > 1 { sub(/\r$/, ""); print }' < "$input" |
    sort -t $'\t' -k3,3 -k4,4 -k2,2n -k1,1 |
    awk -F '\t' -v gap="$gap" '
BEGIN {
    OFS = "\t"
    print "incident_id", "source", "destination", "start_time", \
        "end_time", "transfer_count", "total_bytes", "reasons", "transfer_ids", "types"
}

# Finish the previous incident, if one exists.
function emit(    types) {
    if (count > 0) {
        types = ""
        if ("LARGE_TRANSFER" in reason_seen) types = "single_large"
        if ("REPEATED_TRANSFER" in reason_seen) {
            if (types != "") types = types ";"
            types = types "sustained"
        }
        if ("SPLIT_TRANSFER" in reason_seen) {
            if (types != "") types = types ";"
            types = types "split"
        }
        if ("BLOCKLISTED" in reason_seen) {
            if (types != "") types = types ";"
            types = types "blocklisted"
        }
        print incident_id, src, dst, sprintf("%.0f", start_time), \
            sprintf("%.0f", end_time), count, sprintf("%.0f", total), \
            reasons, transfer_ids, types
    }
}

# Reset the state for a new incident.
function start(src_value, dst_value, time,    r) {
    incident_id++
    src = src_value
    dst = dst_value
    active_pair = src SUBSEP dst
    start_time = time
    end_time = time
    count = 0
    total = 0
    reasons = ""
    transfer_ids = ""
    for (r in reason_seen) delete reason_seen[r]
}

# Add the current transfer and preserve unique detection reasons.
function add(id, time, bytes, codes,    n, i, parts, reason) {
    end_time = time
    count++
    total += bytes
    if (transfer_ids != "") transfer_ids = transfer_ids ","
    transfer_ids = transfer_ids id

    n = split(codes, parts, ";")
    for (i = 1; i <= n; i++) {
        reason = parts[i]
        if (reason != "" && !(reason in reason_seen)) {
            if (reasons != "") reasons = reasons ";"
            reasons = reasons reason
            reason_seen[reason] = 1
        }
    }
}

{
    id = $1
    time = $2 + 0

    # Detector output should already have unique IDs.
    if (id in seen) next
    seen[id] = 1

    pair = $3 SUBSEP $4
    if (count == 0 || pair != active_pair || time - end_time > gap + 0) {
        emit()
        start($3, $4, time)
    }

    add(id, time, $5 + 0, $6)
}

END { emit() }'
