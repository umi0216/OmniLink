#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/go-env.sh
"$go_bin" test -race ./...
python3 -m unittest discover -s tests/python -p 'test_*.py'
