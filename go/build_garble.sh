#!/bin/sh
# Obfuscated build with garble.
# Max-stealth flags: -literals (hide strings), -tiny (strip metadata), -seed=random
# (fresh random seed per build; garble prints the chosen seed).
#
# Current toolchain: Go 1.27.5 + garble v0.18.0 (v0.18.0 requires Go 1.27+).
set -eu
cd "$(dirname "$0")"

GARBLE="${GARBLE:-garble}"

export GOOS=linux GOARCH=amd64 CGO_ENABLED=0

# Static single file (default, recommended):
"$GARBLE" -literals -tiny -seed=random build -trimpath \
	-ldflags "-s -w -buildid=" -o dirtywrap_hardened_garble ./hardened

# Optional PIE variant (ASLR; dynamically linked, needs ld-linux):
# "$GARBLE" -literals -tiny -seed=random build -buildmode=pie -trimpath \
#   -ldflags "-s -w -buildid=" -o dirtywrap_hardened_garble_pie ./hardened

echo "built:"
ls -l dirtywrap_hardened_garble
file dirtywrap_hardened_garble
