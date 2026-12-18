#!/bin/sh
# Build both DirtyWrap PoCs as static single-file Linux x86-64 binaries.
set -eu
cd "$(dirname "$0")"

export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
LDFLAGS="-s -w -buildid="

go build -trimpath -ldflags "$LDFLAGS" -o dirtywrap_astra ./astra
go build -trimpath -ldflags "$LDFLAGS" -o dirtywrap_hardened ./hardened

echo "built:"
ls -l dirtywrap_astra dirtywrap_hardened
file dirtywrap_astra dirtywrap_hardened 2>/dev/null || true
