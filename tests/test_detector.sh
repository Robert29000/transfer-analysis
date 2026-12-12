#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'id\ttimestamp\tsource\tdestination\tsize_bytes\n1\t0\tA\tB\t1000000000\n2\t300\tA\tB\t31000000\n3\t600\tA\tB\t31000000\n4\t601\tA\tB\t30000000\n5\t0\tB\tA\t999999999\n' > "$tmp/transfers.tsv"
printf 'window_id\ttransfer_id\nW1\t1\nW1\t2\nW1\t3\nW1\t3\nW2\t2\nW2\t3\nW2\t4\nW3\t5\n' > "$tmp/windows.tsv"
bash "$root/engine/detector.sh" "$tmp/transfers.tsv" "$tmp/windows.tsv" 1000000000 30000000 3 > "$tmp/out.tsv"
[[ $(wc -l < "$tmp/out.tsv") -eq 4 ]]
grep -Fq $'1\t0\tA\tB\t1000000000\tLARGE_TRANSFER;REPEATED_TRANSFER' "$tmp/out.tsv"
awk -F '\t' 'NR>1 { if ($1==4 || $1==5 || seen[$1]++) exit 1 }' "$tmp/out.tsv"
bash "$root/engine/detector.sh" "$tmp/transfers.tsv" "$tmp/windows.tsv" 2000000000 1000000000 3 > "$tmp/none.tsv"
[[ $(wc -l < "$tmp/none.tsv") -eq 1 ]]
bash "$root/engine/detector.sh" "$tmp/transfers.tsv" "$tmp/windows.tsv" 1000000000 30000000 3 "$tmp/windows.tsv" 1000000001 1000000000 3 > "$tmp/split.tsv"
grep -Fxq $'1\t0\tA\tB\t1000000000\tLARGE_TRANSFER;REPEATED_TRANSFER;SPLIT_TRANSFER' "$tmp/split.tsv"
bash "$root/engine/detector.sh" "$tmp/transfers.tsv" "$tmp/windows.tsv" 1000000000 30000000 3 "$tmp/windows.tsv" 1000000001 1000000000 4 > "$tmp/no-split.tsv"
if grep -q SPLIT_TRANSFER "$tmp/no-split.tsv"; then exit 1; fi
printf 'window_id\ttransfer_id\nW1\t999\n' > "$tmp/bad.tsv"
if bash "$root/engine/detector.sh" "$tmp/transfers.tsv" "$tmp/bad.tsv" 1000000000 30000000 3 >/dev/null 2>&1; then exit 1; fi
printf 'detector tests passed\n'
