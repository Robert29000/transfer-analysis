#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
for tool in python3 bash awk sort grep; do
    command -v "$tool" >/dev/null || { printf 'Missing tool: %s\n' "$tool" >&2; exit 1; }
done
# Add the project root to Python imports without changing the caller's directory.
export PYTHONPATH="$root${PYTHONPATH:+:$PYTHONPATH}"
# Optional report-only filter. It never filters input transfers.
if [[ ${1:-} == --summary ]]; then
    shift
    python3 -m app.main "$@" | grep -E '^(Total records:|Valid transfers:|Skipped invalid records:|Suspicious transfers:|Detected incidents:|Shown incidents:|New incidents:|Updated incidents:|Already reported \(skipped\):|Repeated activity:)'
else
    exec python3 -m app.main "$@"
fi
