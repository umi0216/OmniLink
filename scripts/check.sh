#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/go-env.sh
unformatted="$("$(dirname "$go_bin")/gofmt" -l cmd internal 2>/dev/null || gofmt -l cmd internal)"
if [ -n "$unformatted" ]; then
    printf 'Run gofmt on:\n%s\n' "$unformatted"
    exit 1
fi
"$go_bin" vet ./...
"$go_bin" test -race -timeout 20m ./...
python3 -m unittest discover -s tests/python -p 'test_*.py'
if command -v node >/dev/null 2>&1; then
    while IFS= read -r file; do node --check "$file"; done < <(find internal/webui/static tests/browser -type f \( -name '*.js' -o -name '*.mjs' \) -not -path '*/vendor/*')
else
    printf 'Node.js unavailable; JavaScript syntax checks skipped.\n'
fi
