#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
for script in engine/*.sh tests/*.sh analyze.sh; do
    bash -n "$script"
done
for script in tests/test_*.sh; do
    bash "$script"
done
python3 -m unittest discover -v
