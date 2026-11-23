#!/usr/bin/env bash
# Cross-compile the e2e cases to a shared object. Decompilation is handled by
# the test harness via ensure_decomp() with persistent caching.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
build="${BUILD_DIR:-$here/build}"
cc="${CC:-mipsel-linux-gnu-gcc}"

mkdir -p "$build"
lib="$build/cases.so"

# Build a shared object: the exported case functions are retained and named
# without needing a main(). -fno-builtin keeps memcpy/memset/memmove as real
# calls (the sinks); -O1 keeps the guard/branch structure without aggressive
# elision; -g aids symbolization.
cases=$(find "$here/cases" -name '*.c' -type f)
"$cc" -O1 -fno-builtin -fPIC -shared -g -I"$here/cases" -o "$lib" \
    $cases

echo "$lib"
