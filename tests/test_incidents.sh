#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'id\ttimestamp\tsource\tdestination\tsize_bytes\treasons\n3\t1201\tA\tB\t30\tLARGE_TRANSFER\n2\t600\tA\tB\t20\tREPEATED_TRANSFER\n1\t0\tA\tB\t10\tLARGE_TRANSFER\n2\t600\tA\tB\t20\tREPEATED_TRANSFER\n4\t600\tB\tA\t50\tLARGE_TRANSFER\n' > "$tmp/suspicious.tsv"
bash "$root/engine/incidents.sh" "$tmp/suspicious.tsv" 600 > "$tmp/out.tsv"
[[ $(wc -l < "$tmp/out.tsv") -eq 4 ]]
grep -Fxq $'1\tA\tB\t0\t600\t2\t30\tLARGE_TRANSFER;REPEATED_TRANSFER\t1,2\tsingle_large;sustained' "$tmp/out.tsv"
grep -Fxq $'2\tA\tB\t1201\t1201\t1\t30\tLARGE_TRANSFER\t3\tsingle_large' "$tmp/out.tsv"
printf 'id\ttimestamp\tsource\tdestination\tsize_bytes\treasons\n1\t0\tA\tC\t10\tBLOCKLISTED\n2\t10\tA\tD\t50\tLARGE_TRANSFER;BLOCKLISTED\n' > "$tmp/blocked.tsv"
bash "$root/engine/incidents.sh" "$tmp/blocked.tsv" 600 > "$tmp/blocked_out.tsv"
grep -Fxq $'1\tA\tC\t0\t0\t1\t10\tBLOCKLISTED\t1\tblocklisted' "$tmp/blocked_out.tsv"
grep -Fxq $'2\tA\tD\t10\t10\t1\t50\tLARGE_TRANSFER;BLOCKLISTED\t2\tsingle_large;blocklisted' "$tmp/blocked_out.tsv"
head -n 1 "$tmp/suspicious.tsv" > "$tmp/empty.tsv"
bash "$root/engine/incidents.sh" "$tmp/empty.tsv" 600 > "$tmp/none.tsv"
[[ $(wc -l < "$tmp/none.tsv") -eq 1 ]]
printf 'incident tests passed\n'
