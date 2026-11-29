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
9 architectures (MIPS LE/BE 32, ARM LE 32, ARM64, x86-64, i686, PowerPC 32 BE,
MIPS64 LE, RISC-V 64 LE) and exercises the real pipeline. 104 tests x 9 arches =
936 parametrizations (842 pass, 110 skipped). Cases are organized by category: `allocs/`,
`guards/`, `negatives/`, `sinks/` (string, I/O, wide-char, buffered I/O, wrappers,
compare, command injection), `structural/`, `unguarded/`.

## CVE ground-truth tests

The end-to-end suite also includes CVE rediscovery tests (`tests/e2e/cve/`). Precompiled
binaries with `cve.toml` metadata are tested against expected findings. Run with `make e2e`
(set `BINPROBE_CVE=1` to include CVE tests). Currently: 15 CVEs integrated, 12 PASS
(CVE-2017-14491, CVE-2017-14493, CVE-2026-53921, CVE-2015-1863, CVE-2020-24490,
CVE-2026-36356, CVE-2014-9766, CVE-2026-102805, CVE-2020-12654, CVE-2020-35738,
CVE-2026-41445, CVE-2022-27114), 1 partial (CVE-2020-8597: `eap_response` PASS,
`eap_request` xfail), 1 xfail (CVE-2015-5297), 1 skipped (CVE-2020-12653).

### Requirements

- Docker
- Host Ghidra (`GHIDRA_INSTALL_DIR`, Java 23+)
