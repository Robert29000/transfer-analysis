#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

[[ $# -eq 1 ]] || die 'Usage: baseline.sh <transfers.tsv>'
input=$1
[[ -f "$input" && -r "$input" ]] || die "Cannot read $input"
header=$(head -n 1 < "$input")
[[ ${header%$'\r'} == $'id\ttimestamp\tsource\tdestination\tsize_bytes' ]] \
    || die 'Invalid transfers.tsv header'

# Remove the header and sort by transfer size for median calculations.
awk 'NR > 1 { sub(/\r$/, ""); print }' < "$input" |
    sort -t $'\t' -k5,5n |
    awk -F '\t' '
BEGIN { OFS = "\t" }

# Save one size in the statistics for a group.
function collect(key, bytes) {
    count[key]++
    total[key] += bytes
    sizes[key, count[key]] = bytes
}

# Print one overall or per-pair statistics row.
function report(scope, src, dst, key,    n, mid, median, mean, rate, low, high) {
    n = count[key] + 0
    if (n == 0) {
        print scope, src, dst, 0, 0, "NA", "NA", "NA", "NA", "NA"
        return
    }

    mid = int(n / 2)
    if (n % 2 == 1)
        median = sizes[key, mid + 1]
    else
        median = (sizes[key, mid] + sizes[key, mid + 1]) / 2

    mean = total[key] / n
    low = sizes[key, 1]
    high = sizes[key, n]
    rate = "NA"
    if (duration > 0)
        rate = sprintf("%.2f", n * 3600 / duration)

    print scope, src, dst, n, sprintf("%.0f", total[key]), \
        sprintf("%.2f", mean), sprintf("%.2f", median), \
        sprintf("%.0f", low), sprintf("%.0f", high), rate
}

{
    timestamp = $2 + 0
    bytes = $5 + 0
    key = $3 SUBSEP $4

    if (NR == 1 || timestamp < first_time) first_time = timestamp
    if (NR == 1 || timestamp > last_time) last_time = timestamp

    if (!(key in count)) {
        pairs[++pair_count] = key
        source[key] = $3
        destination[key] = $4
    }

    collect("ALL", bytes)
    collect(key, bytes)
}

END {
    duration = last_time - first_time
    print "scope", "source", "destination", "transfer_count", \
        "total_bytes", "mean_bytes", "median_bytes", "min_bytes", \
        "max_bytes", "transfers_per_hour"

    report("ALL", "-", "-", "ALL")
    for (i = 1; i <= pair_count; i++) {
        key = pairs[i]
        report("PAIR", source[key], destination[key], key)
    }
}'
