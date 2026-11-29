#!/usr/bin/env bash
# Fail if any e2e case function name is defined more than once.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dupes=$(grep -rh 'E2E_CASE' "$here/cases/" \
    | grep -oP '(pos|neg)_\w+' \
    | sort | uniq -d)

if [ -n "$dupes" ]; then
    echo "ERROR: duplicate e2e function names:" >&2
    echo "$dupes" >&2
    echo "Each function must be unique across all case files." >&2
    exit 1
fi
