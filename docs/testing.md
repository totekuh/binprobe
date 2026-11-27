# Testing

## Unit tests

```bash
make test   # fast pure-python unit tests (no Ghidra or Docker)
```

No driver binary lives in the repo. Unit tests build pcode models in memory.

## End-to-end tests

```bash
make e2e    # Docker: cross-compile authored MIPS C cases and run the full
            # ghidra-decomp -> detect -> Z3 pipeline against them
```

The end-to-end suite (`tests/e2e/`) cross-compiles its own `pos_*`/`neg_*` cases to
MIPS:LE:32 and ARM:LE:32 shared objects and exercises the real pipeline. Cases are
organized by category: `allocs/`, `guards/`, `negatives/`, `sinks/` (string, I/O,
wide-char, buffered I/O, wrappers, compare, command injection), `structural/`,
`unguarded/`.

## CVE ground-truth tests

The end-to-end suite also includes CVE rediscovery tests (`tests/e2e/cve/`). Precompiled
binaries with `cve.toml` metadata are tested against expected findings. Run with `make e2e`
(set `BINPROBE_CVE=1` to include CVE tests). Currently: 9 CVEs integrated, 7 PASS
(CVE-2017-14491, CVE-2017-14493, CVE-2020-8597, CVE-2026-53921, CVE-2015-1863,
CVE-2020-24490, CVE-2026-36356), 2 skipped (CVE-2020-12653, CVE-2020-12654).

### Requirements

- Docker
- Host Ghidra (`GHIDRA_INSTALL_DIR`, Java 23+)
