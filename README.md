# binprobe

[![CI](https://github.com/totekuh/binprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/totekuh/binprobe/actions/workflows/ci.yml)

Binary vulnerability prober: sink-anchored data-flow analysis over **Ghidra high-pcode + Z3**.

Discovers heap buffer overflows where a bounds check exists but uses the wrong constant,
so the guard permits more bytes than the destination buffer holds.

## How it works

Detection is **sink-anchored data-flow** over Ghidra SSA high-pcode (the
`*.pcode.json` emitted by `ghidra-decomp --pcode`). For each function:

1. **Find write sinks** — calls to generic copy functions (`memcpy`, `memmove`,
   `copy_from_user`, `strncpy`, `snprintf`, …) whose length operand is a positional
   argument.
2. **Slice the length** — backward def-use slice of the sink's length operand.
3. **Link a guard (with direction)** — among the `CBRANCH` compares whose block
   *dominates* the sink, find those whose operands share a varnode with the length slice
   (so the guard bounds *this* length, even when it bounds a sum that only shares a
   sub-term), then keep only the ones that bound the length from *above* on the path that
   reaches the sink. The length must flow into the bounded operand, and whether the sink
   runs on the compare's true or false edge is resolved from the block's successor
   ordering — so a lower-bound check (`len >= MIN`) or a return-early guard
   (`if (n > cap) return`) is read correctly, not as an overflow.
4. **Recover capacity** — the destination buffer's size: a constant-sized allocation
   (matched generically by name, read at its known size argument) linked to the sink
   buffer, or a stack-local extent when the destination is a stack slot. When the link is
   ambiguous the capacity is reported at low confidence rather than guessed.
5. **Compare + verify** — if the guard's admitted maximum length exceeds capacity, Z3
   confirms a length exists that passes the guard yet overflows, modelling the compare's
   width and signedness (a signed guard admits a negative length that wraps to a huge
   `size_t` copy).

Nothing is target-specific: sinks and allocators are matched by generic libc/kernel names
(and the `alloc` substring), never by any one driver's symbols.

## Install

```bash
make install
```

Requires `ghidra-decomp` (with `--pcode`, v1.1.0+) for the decompilation step. Not needed
when you pass a directory of pre-generated `*.pcode.json`.

## Usage

```bash
# Full pipeline: decompile to high-pcode + detect + verify
binprobe firmware.ko

# Scan a directory of pre-generated *.pcode.json directly
binprobe ./decompiled/functions/

# JSON output
binprobe firmware.ko --json-output

# SARIF 2.1.0 output (also written to results.sarif)
binprobe firmware.ko --sarif

# Keep only high-confidence findings with a gap of at least 16 bytes, in
# functions whose name matches a regex
binprobe firmware.ko --confidence high --min-gap 16 --function '^RTMP'

# Parallelise detection (0 = one worker per CPU, 1 = serial)
binprobe firmware.ko --jobs 0

# Force re-decompilation (ignore cache)
binprobe firmware.ko --force-decomp
```

Results are written to a self-describing directory (or `-o DIR`):
`./<stem>-<hash12>-results/` for a binary, `./<dirname>-results/` for a pcode directory.
Each holds `candidates.json`, `verified.json`, and `results.sarif` (when `--sarif` is used).

## Output

```
[+] RTMPDeFragmentDataFrame @ 00087514_..._RTMPDeFragmentDataFrame.pcode.json
    sink:       memmove (length bounded by guard)
    capacity:   0x800 (2048B) via RTMP_AllocateFragPacketBuffer(2048) [high confidence]
    guard:      INT_LESSEQUAL bound 0x92a <= capacity 0x800
    guard max:  0x92a (2346B)
    gap:        298B — guard permits 298B more than capacity
    example:    length 2080B passes guard, exceeds capacity by 32B
    z3:         sat
```

## Testing

```bash
make test   # fast pure-python unit tests (no Ghidra or Docker)
make e2e    # Docker: cross-compile authored MIPS C cases and run the full
            # ghidra-decomp -> detect -> Z3 pipeline against them
```

No driver binary lives in the repo. Unit tests build pcode models in memory; the
end-to-end suite (`tests/e2e/`) cross-compiles its own `pos_*`/`neg_*` cases to a
MIPS:LE:32 shared object and exercises the real pipeline. `make e2e` needs Docker and a
host Ghidra (`GHIDRA_INSTALL_DIR`, Java 23+).

## Limitations

- **Capacity linking is high-confidence only when linked.** A specific allocation is tied to
  a specific sink buffer when the destination derives from the allocation's return (direct),
  when the allocation is stored into a struct field the destination is loaded from
  (field-matched, order-independent), or when an out-param allocator's buffer reaches the
  destination (via Ghidra's `INDIRECT` model). All three are high confidence. When no link is
  found we fall back to the single / smallest constant allocation (low confidence) or a stack
  extent, so an unlinked capacity can be wrong.
- **Call sinks only.** Copy *loops* (`STORE` under a CFG back-edge) are not yet detected.

## Reliability

The analysis fails loudly rather than silently. A `*.pcode.json` that cannot be parsed
(schema drift, corruption) is reported to stderr and counted, never dropped; a run where
*nothing* parsed exits non-zero instead of reporting "0 candidates". A decompilation that
produces no functions, or a cached decomp whose function count no longer matches its
manifest, is rejected and re-run. The detector never substitutes a guessed buffer size: an
unknown allocator wrapper whose size cannot be determined, or a comparison whose direction
or operand width is unknown, yields no finding rather than a wrong one.
