#!/usr/bin/env bash
# Source after changing to the workspace root. All generated data stays ignored.
go_bin="${GO_BIN:-go}"
if ! command -v "$go_bin" >/dev/null 2>&1 && [ -x .local/toolchain/go/bin/go ]; then
    go_bin="$PWD/.local/toolchain/go/bin/go"
fi
mkdir -p bin .local/go-cache .local/go-mod-cache
export GOCACHE="$PWD/.local/go-cache"
export GOMODCACHE="$PWD/.local/go-mod-cache"
