# sem-boundcheck

Find allocation/guard mismatches in binary drivers via **Ghidra + semgrep + Z3**.

Discovers heap buffer overflows where a bounds check exists but uses the wrong constant, allowing more data than the allocation.

## Pipeline

1. **Ghidra decompilation** — decompile binary into per-function C files via `ghidra-decomp`
2. **Semgrep scan** — find allocation sites and bounds checks with generic pattern rules
3. **Comparator** — cross-reference allocations vs guards per function, flag mismatches
4. **Z3 verification** — prove overflow is possible with concrete satisfying inputs

## Install

```bash
make install
```

Requires `ghidra-decomp` for decompilation step (optional if providing pre-decompiled source).

## Usage

```bash
# Full pipeline: decompile + scan + compare + verify
sem-boundcheck firmware.ko

# Skip decompilation, use existing decompiled source
sem-boundcheck firmware.ko --decomp-dir firmware_decomp/

# Scan a directory of .c files directly
sem-boundcheck ./decompiled_source/

# JSON output
sem-boundcheck firmware.ko --json-output

# Custom semgrep rules
sem-boundcheck firmware.ko --rules ./my_rules/
```

## Output

```
  [1] RTMPDeFragmentDataFrame
      Allocation: 0x800 (2048 bytes)
      Guard:      0x92a (2346 bytes)
      Gap:        298 bytes past allocation
      Model:      single_write
      Proof:      write 2080 bytes (0x820), passes check, overflows by 32 bytes
      Status:     OVERFLOW CONFIRMED (sat)
```

## Custom Rules

Semgrep rules are in `src/sem_boundcheck/rules/`. Add YAML files for additional allocation functions or bounds check patterns specific to your target.
