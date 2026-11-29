#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/go-env.sh
source_version="$(python3 scripts/build/source_version.py)"
CGO_ENABLED=0 GOOS="${GOOS:-linux}" GOARCH="${GOARCH:-amd64}" "$go_bin" build -trimpath \
    -ldflags="-s -w -X main.version=$source_version" -o bin/omnilink ./cmd/omnilink
cp bin/omnilink bin/stun-turn
printf 'Built bin/omnilink (compat: bin/stun-turn) (%s)\n' "$source_version"
