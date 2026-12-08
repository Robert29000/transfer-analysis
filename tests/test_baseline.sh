#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'id\ttimestamp\tsource\tdestination\tsize_bytes\n1\t0\tA\tB\t10\n2\t3600\tA\tB\t30\n3\t1800\tB\tA\t20\n' > "$tmp/transfers.tsv"
bash "$root/engine/baseline.sh" "$tmp/transfers.tsv" > "$tmp/baseline.tsv"
# Whole-dataset statistics: count, total, mean, median, min, max, rate.
awk -F '\t' '$1=="ALL" { if($4==3 && $5==60 && $6==20 && $7==20 && $8==10 && $9==30 && $10==3) ok=1 } END { exit !ok }' "$tmp/baseline.tsv"
awk -F '\t' '$1=="PAIR" && $2=="A" && $3=="B" { if($4==2 && $5==40 && $6==20 && $7==20 && $10==2) ok=1 } END { exit !ok }' "$tmp/baseline.tsv"
head -n 1 "$tmp/transfers.tsv" > "$tmp/empty.tsv"
bash "$root/engine/baseline.sh" "$tmp/empty.tsv" | awk -F '\t' '$1=="ALL" && $4==0 && $6=="NA" {ok=1} END {exit !ok}'
if bash "$root/engine/baseline.sh" "$tmp/missing" >/dev/null 2>&1; then exit 1; fi
printf 'baseline tests passed\n'
