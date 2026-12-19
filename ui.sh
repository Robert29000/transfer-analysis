#!/usr/bin/env bash
# Task 8: open the interface for the runs saved in the current folder.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
command -v python3 >/dev/null || { printf 'Missing tool: python3\n' >&2; exit 1; }
# Same as analyze.sh: import from the project, but keep the caller's folder.
export PYTHONPATH="$root${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m app.ui "$@"
