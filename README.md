# binprobe

[![CI](https://github.com/totekuh/binprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/totekuh/binprobe/actions/workflows/ci.yml)

**Static vulnerability scanner for compiled binaries.**

Feed it firmware, kernel modules, or any ELF and get back proven vulnerabilities: buffer overflows (wrong bounds, missing bounds, inlined copies), command injection through unchecked system/popen arguments, integer overflows that produce undersized allocations, and read-past-buffer in comparison and I/O sinks.

The target gets decompiled, high-pcode is extracted, and six detection strategies run sink-anchored data-flow analysis. Each finding is backed by a Z3 bitvector proof or a provenance trace.

## Quick demo

```bash
binprobe scan firmware.ko
```

```
[*] binprobe v0.7.0
[*] target: /path/to/firmware.ko
[*] sha256: a1b2c3...
[+] cache hit: 342 functions
[+] 342 functions, 87 write sinks, 3 candidates
[*] verifying with z3...
[+] RTMPDeFragmentDataFrame: sat — gap 298B
```

## Key capabilities

- **Sink-anchored detection** — starts from write sinks (`memcpy`, `copy_from_user`, `strncpy`, …), not patterns or signatures
- **Z3-proven overflows** — every finding is backed by a satisfying assignment, not a heuristic
- **Capacity linking** — ties the destination buffer to its allocation across function boundaries (7-tier: direct, out-param, field-matched, struct field gap, cross-function alloc map, interprocedural caller walk, stack locals)
- **Unguarded copy detection** — catches missing bounds checks, not just wrong ones; sees through false guards (protocol checks, lower bounds, unevaluable comparisons)
- **Path verification** — simultaneous multi-guard Z3 feasibility check eliminates false positives where individual guards look insufficient but collectively constrain the length
- **Command injection provenance** — backward-slices `system`/`popen`/`execve` args, reports non-constant origins with Z3-verified chain liveness (tainted data must survive from writer to sink)
- **Integer overflow detection** — proves multiplication/addition in allocator size arguments can wrap the bitvector width (CWE-190), producing undersized buffers. Reports minimum trigger value for triage.
- **Cross-pointer FP suppression** — dataflow-based guard relevance for 3+ param functions: backward-slices write destinations and verifies the guarded parameter actually reaches them. Eliminates ~95% of false positives in kernel handler code.
- **Noreturn modeling** — longjmp/exit/abort blocks pruned from CFG, fixing false dominance from phantom fall-through edges
- **Finding tiers** — confirmed-bounded / confirmed-local / suspected / needs-context classification based on capacity confidence, guard type, and JNI boundary context
- **CVE-tested** — validated against 17 real CVEs (15 PASS + 2 recovered this release): CVE-2017-14491/14493 (dnsmasq), CVE-2020-8597 (pppd EAP unguarded copy), CVE-2026-53921 (odhcpd store-extent), CVE-2015-1863 (wpa_supplicant P2P), CVE-2020-24490 (BleedingTooth), CVE-2026-36356 (GoAhead cmd injection), CVE-2014-9766 (pixman int overflow), CVE-2026-102805 (stb_image_write), CVE-2020-12653/12654 (mwifiex), CVE-2020-35738 (WavPack), CVE-2026-41445 (KissFFT), CVE-2022-27114 (HTMLDoc)
- **Multi-arch** — tested on 9 architectures (MIPS LE/BE, ARM, ARM64, x86-64, i686, PowerPC 32, MIPS64, RISC-V 64); 125 cases × 9 arches + 5 compiler configs
- **SARIF output** — findings drop into code-scanning dashboards and IDEs
- **Caching** — decompilation results are cached by SHA-256; re-runs are instant

## How Z3 fits in

Most binary analysis tools flag "this looks suspicious" and leave you to figure out if it's real. binprobe uses [Z3](https://github.com/Z3Prover/z3), a formal verification solver, to mathematically prove each finding before reporting it.

The idea: every variable in the binary (copy lengths, guard comparisons, allocation sizes) maps to a fixed-width integer — the same bitvectors the CPU actually computes on. Z3 reasons about these bitvectors the way the hardware would, including overflow and sign behavior. When binprobe finds a bounds check, it asks Z3: "does a concrete input value exist that passes this guard AND exceeds the buffer capacity?" If Z3 says SAT (satisfiable), the overflow is proven and Z3 hands back the exact witness value. If UNSAT, the guard is tight and the finding is dropped.

This matters for three reasons:

1. **Signed vs unsigned confusion** — a guard using signed comparison (`<` on a signed int) looks correct but allows negative values that wrap to huge unsigned lengths on the actual `memcpy`. Z3 models both interpretations on the same bitvector and catches the wrap. This is how CVE-2020-8597 (pppd) was found: a signed guard with bound 0x10 on a 256-byte buffer.

2. **Compound guards** — real code has nested `if` chains with AND/OR/NOT conditions. Instead of building a truth table, binprobe encodes the full condition tree as a Z3 expression and lets the solver determine whether the length-constraining branch actually fires.
3. **False positive elimination** — after detection, all dominating branch conditions between function entry and the sink are encoded as simultaneous Z3 constraints. If the combined path is UNSAT (no feasible execution reaches the sink with an overflowing length), the finding is dropped. This catches cases where individual guards look insufficient but collectively prevent overflow.

Z3 is also used for:
- **Integer overflow proof** — proving that `height * stride` or `count + offset` in an allocator's size argument can wrap the bitvector width, producing an undersized buffer (CWE-190)
- **Chain liveness** — verifying that tainted data written by `sprintf` survives to a `system()` call (not killed by an intervening `memset` or overwrite) for command injection findings
- **Store-extent verification** — proving that the minimum buffer size guaranteed by a guard is smaller than the total bytes written through constant-length stores

The solver runs in QF_BV (quantifier-free bitvector logic) using `BitVec`, `ULE`/`ULT`, and `Optimize` — the fragment that maps directly to machine arithmetic.

## Prerequisites

- Python 3.10+
- `ghidra-decomp` v1.5.3+ (with `--pcode` and `--alloc-map` support) for the decompilation
  step; v1.5.6+ recommended for schema v9 (richer type annotations, caller-site arg types).
  Not needed when passing a directory of pre-generated `*.pcode.json`.

## Installation

```bash
make install
```

## Documentation

| Guide | Description |
|-------|-------------|
| [How it works](docs/how-it-works.md) | Detection pipeline, capacity linking, checker architecture |
| [Usage](docs/usage.md) | CLI examples, filtering, output format, SARIF |
| [Testing](docs/testing.md) | Unit tests, end-to-end suite, requirements |
| [Limitations](docs/limitations.md) | Known gaps, reliability guarantees |

## Commands

```
binprobe scan TARGET         Full pipeline: decompile + detect + verify
  -o, --output DIR           Results output directory
  --json-output              JSON instead of human-readable report
  --sarif                    SARIF 2.1.0 output
  --confidence [high|medium|low]  Filter by capacity confidence
  --min-gap N                Filter by minimum gap (bytes)
  --function REGEX           Filter by function name
  --checker NAME             Run only named checkers (repeatable)
  --gdt PATH                 Ghidra .gdt type archive for decompilation
  --jobs N                   Parallel workers (0 = per CPU, 1 = serial)
  -v, --verbose              Enable debug logging
  --force-decomp             Force re-decompilation

binprobe cache list|clear|info   Manage decompilation cache
binprobe results list|show|clear Manage scan results cache
```

## License

MIT
