#!/usr/bin/env bash
set -euo pipefail

BINARY=${1:?release binary path required}
BYTES=$(wc -c < "$BINARY")
if (( BYTES <= 0 )); then
    echo "::error::Release binary is empty: $BINARY"
    exit 1
fi
MIB=$(awk -v b="$BYTES" 'BEGIN { printf "%.2f", b / 1048576 }')
echo "Release binary: $BINARY ($BYTES bytes / ${MIB} MiB)"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    echo "Binary size: $BYTES bytes (${MIB} MiB)." >> "$GITHUB_STEP_SUMMARY"
fi
# Every release target runs on its native runner. This is only a startup check.
"$BINARY" --version
