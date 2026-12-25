#!/usr/bin/env bash
# Cross-compile the e2e cases to a shared object. Decompilation is handled by
# the test harness via ensure_decomp() with persistent caching.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
build="${BUILD_DIR:-$here/build}"
cc="${CC:-mipsel-linux-gnu-gcc}"
opt="${OPT:--O1}"

mkdir -p "$build"
lib="$build/cases.so"

# Catch duplicate function names before the linker does.
bash "$here/check_duplicates.sh"

# Build a shared object: the exported case functions are retained and named
# without needing a main(). -fno-builtin keeps memcpy/memset/memmove as real
# calls (the sinks); OPT controls the optimization level (default -O1 keeps
# the guard/branch structure without aggressive elision); -g aids symbolization.
cases=$(find "$here/cases" -name '*.c' -type f)
$cc $opt -fno-builtin -fPIC -shared -g -I"$here/cases" -o "$lib" \
    $cases

echo "$lib"
