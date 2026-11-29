# Testing

## Unit tests

```bash
make test   # fast pure-python unit tests (no Ghidra or Docker)
```

No driver binary lives in the repo. Unit tests build pcode models in memory.
618 tests covering all checkers, solver, IR, dataflow, capacity, enrichment modules.

## End-to-end tests

```bash
make e2e    # Docker: cross-compile authored C cases and run the full
            # ghidra-decomp -> detect -> Z3 pipeline against them
```

The end-to-end suite (`tests/e2e/`) cross-compiles its own `pos_*`/`neg_*` cases to
9 architectures (MIPS LE/BE 32, ARM LE 32, ARM64, x86-64, i686, PowerPC 32 BE,
MIPS64 LE, RISC-V 64 LE) with 5 compiler configs (gcc -O1, gcc -O0, gcc -Os, gcc -O3,
clang -O2). 125 cases organized by category: `allocs/` (allocator variants, int overflow
trigger), `guards/` (compound, noreturn), `negatives/`, `sinks/` (string, I/O, wide-char,
buffered I/O, wrappers, compare, command injection), `structural/` (cross-pointer, ratio
filter), `store_extent/` (sink type, struct bounds), `unguarded/`.

A `check_duplicates.sh` guard runs before compilation to prevent duplicate function names
across case files (all cases link into one shared object).

## CVE ground-truth tests

The end-to-end suite also includes CVE rediscovery tests (`tests/e2e/cve/`). Precompiled
binaries with `cve.toml` metadata are tested against expected findings. Run with `make e2e`
(set `BINPROBE_CVE=1` to include CVE tests). Currently: 15 CVEs integrated, 17 PASS
(CVE-2017-14491, CVE-2017-14493, CVE-2020-8597 eap_request + eap_response, CVE-2026-53921,
CVE-2015-1863, CVE-2020-24490, CVE-2026-36356, CVE-2014-9766, CVE-2026-102805,
CVE-2020-12653, CVE-2020-12654, CVE-2020-35738, CVE-2026-41445, CVE-2022-27114),
1 skipped (CVE-2015-5297: needs 32-bit build + pointer-arithmetic-wrap checker).

### Requirements

- Docker
- Host Ghidra (`GHIDRA_INSTALL_DIR`, Java 23+)
