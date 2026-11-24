# Usage

## Basic usage

```bash
# Full pipeline: decompile to high-pcode + detect + verify
binprobe scan firmware.ko

# Scan a directory of pre-generated *.pcode.json directly
binprobe scan ./decompiled/functions/

# JSON output
binprobe scan firmware.ko --json-output

# SARIF 2.1.0 output (also written to results.sarif)
binprobe scan firmware.ko --sarif
```

## Filtering

```bash
# Keep only high-confidence findings with a gap of at least 16 bytes,
# in functions whose name matches a regex
binprobe scan firmware.ko --confidence high --min-gap 16 --function '^RTMP'
```

## Performance

```bash
# Parallelise detection (0 = one worker per CPU, 1 = serial)
binprobe scan firmware.ko --jobs 0

# Force re-decompilation (ignore cache)
binprobe scan firmware.ko --force-decomp

# Enable debug logging
binprobe scan firmware.ko -v
```

## Results

When `-o DIR` is given, results are written there: `candidates.json`, `verified.json`, and
`results.sarif` (when `--sarif`). Otherwise results are auto-cached in
`~/.cache/binprobe/results/<sha256>/` and can be managed with `binprobe results list|show|clear`.

## Example output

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

All options support `--help`:

```bash
binprobe --help
```
