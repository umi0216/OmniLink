#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
probe_output="${1:-.local/ice-lab/iceprobe}"
probe_go="${GO_BIN:-go}"
if ! command -v "$probe_go" >/dev/null 2>&1 && [ -x .local/toolchain/go/bin/go ]; then
    probe_go="$PWD/.local/toolchain/go/bin/go"
fi
mkdir -p "$(dirname "$probe_output")" .local/ice-lab/go-mod-cache .local/ice-lab/go-cache
probe_output="$(realpath "$probe_output")"
export GOMODCACHE="$PWD/.local/ice-lab/go-mod-cache"
export GOCACHE="$PWD/.local/ice-lab/go-cache"
cd experiments/iceprobe
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$probe_go" build -trimpath -o "$probe_output" .
printf 'Built isolated ICE probe\n'
