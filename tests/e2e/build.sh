#!/usr/bin/env bash
# Cross-compile the e2e cases to a MIPS:LE:32 ELF and decompile them to pcode.
# Produces $BUILD_DIR/decomp/functions/*.pcode.json for the detector to consume.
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

rm -rf "$build/decomp"
ghidra-decomp --combined --pcode -o "$build/decomp" "$lib"

echo "$build/decomp"
