# binprobe

[![CI](https://github.com/totekuh/binprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/totekuh/binprobe/actions/workflows/ci.yml)

**Static vulnerability scanner for compiled binaries.**

Feed it firmware, kernel modules, or any ELF and get back exploitable write sinks you can later follow up on - buffer overflows where the bounds check uses the wrong constant or is missing entirely. 

The target gets decompiled, high-pcode is extracted, and write sinks are located via data-flow analysis. Each sink's destination buffer capacity is recovered and compared against the bounds check (if any). 
A Z3 solver then verifies whether a concrete input exists that passes the guard yet overflows the buffer.

## Quick demo

```bash
binprobe scan firmware.ko
```

```
[*] binprobe v0.6.0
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
- **Integer overflow detection** — proves multiplication/addition in allocator size arguments can wrap the bitvector width (CWE-190), producing undersized buffers
- **CVE-tested** — validated against 9 real CVEs: CVE-2017-14491 (dnsmasq heap overflow), CVE-2017-14493 (dnsmasq DHCPv6 stack overflow), CVE-2020-8597 (pppd EAP signed guard mismatch), CVE-2026-53921 (odhcpd store-extent overflow), CVE-2015-1863 (wpa_supplicant P2P heap overflow), CVE-2020-24490 (BleedingTooth inlined memcpy), CVE-2026-36356 (GoAhead command injection), CVE-2014-9766 (pixman integer overflow), CVE-2026-102805 (stb_image_write allocation wrap)
- **Multi-arch** — tested on 9 architectures (MIPS LE/BE, ARM, ARM64, x86-64, i686, PowerPC 32, MIPS64, RISC-V 64); 104 tests × 9 arches
- **SARIF output** — findings drop into code-scanning dashboards and IDEs
- **Caching** — decompilation results are cached by SHA-256; re-runs are instant

## Prerequisites

- Python 3.10+
- `ghidra-decomp` v1.5.3+ (with `--pcode` and `--alloc-map` support) for the decompilation
  step. Not needed when passing a directory of pre-generated `*.pcode.json`.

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
