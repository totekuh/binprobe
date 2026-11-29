# Field Test v2: binprobe 0.7.0 vs JDK 25 Native Libraries

Rescan of same 5 JDK 25 libraries after implementing v1 handoff items.
Comparison against v0.6.x baseline from `~/bug-bounty/jvm/data/binprobe/`.

## Results

| Binary | v0.6.x | v0.7.0 | Δ | Tier breakdown |
|--------|--------|--------|---|----------------|
| `libjavajpeg.so` | 17 | 13 | -4 | bounded=1, local=8, needs-context=4 |
| `liblcms.so` | 3 | 2 | -1 | needs-context=2 |
| `libzip.so` | 5 | 6 | +1 | bounded=1, local=3, suspected=2 |
| `libsplashscreen.so` | 15 | 12 | -3 | local=11, needs-context=1 |
| `libawt.so` | 371 | 354 | -17 | bounded=160, local=160, needs-context=22, suspected=12 |
| **TOTAL** | **411** | **387** | **-24** | |

Results saved at: `~/bug-bounty/jvm/data/binprobe-v2/{jpeg,lcms,zip,splash,awt}/`

## What improved

### Noreturn modeling — WORKING
Killed 4 JPEG FPs. libjpeg uses `longjmp` via ERREXIT macro — functions after
ERREXIT calls are dead code. v0.7.0 correctly prunes these paths. The
`imageio_fill_input_buffer` 1B findings that survived are correctly tagged
`needs-context` instead of `confirmed`.

### Finding tiers — WORKING
Correctly stratifies findings:
- `confirmed-bounded`: overflow proven AND allocation linked. Highest confidence.
- `confirmed-local`: overflow proven within function scope.
- `needs-context`: depends on caller behavior (JNI boundary, error handlers).
- `suspected`: arithmetic overflow exists but allocation size unknown.

The `setHuffTable` 272B overflow is correctly `confirmed-bounded` (real bug,
allocation is local). The `Java_*` JNI entry points are correctly `needs-context`.

### JNI detection — WORKING (partially)
`jni_binary=true` on all 5 libraries (they all export `Java_*` symbols).
`needs-context` tier correctly captures findings in `Java_*` functions.

### Store-extent improvements — WORKING
splash 15→12, lcms 3→2. Cross-pointer suppression and struct-size awareness
removed 4 false positives from store-extent checker.

## What still needs work

### 1. AWT blit functions: 160 `confirmed-bounded` should be `needs-context`

The biggest remaining FP source. Functions like `ByteGrayToIntArgbConvert`,
`IntArgbToFourByteAbgrConvert`, etc. (160 functions) are tagged
`confirmed-bounded` but they're pixel format conversion blits called through
JNI. Java's `BufferedImage` validates dimensions before calling native blits.

**The pattern:** These functions take `(src*, dst*, param3)` where `param3` is
a pixel count. The store-extent checker sees the write extent exceeds the guard
on `param3`. But `param3` comes from Java-validated image dimensions.

**Fix:** When a function is NOT a `Java_*` export but is called FROM a `Java_*`
export (1-2 hops), and its size parameters trace back to JNI calls
(`GetArrayLength`, `GetIntField` on image dimensions), it should be
`needs-context` not `confirmed-bounded`.

This requires the **call chain reconstruction** to work beyond 1 hop. Currently
call chains are `[{address, name}]` with a single entry — not useful. Need the
full path from `Java_sun_java2d_loops_*` → blit function.

### 2. Call chain reconstruction — NOT WORKING

Every finding has `call_chain: [{address: "XXXXX", name: "XXXXX"}]` — just the
function's own address. The handoff asked for exported-symbol-to-sink paths.
This would let a triager immediately see: "exported JNI function → 2 internal
calls → vulnerable function" and assess reachability.

**Expected:** `call_chain: [{name: "Java_sun_java2d_loops_...", address: "..."}, {name: "inner_blit", address: "..."}, {name: "setHuffTable", address: "..."}]`

**Got:** `call_chain: [{address: "102400", name: "102400"}]`

### 3. `min_trigger_value` for int-overflow — NOT VISIBLE

The commit message mentions `min_trigger_value` but it doesn't appear in the
verified.json output for int-overflow findings. The lcms `createNativeTransform`
finding should show "needs >2^30 profiles" as the minimum trigger. Currently
just shows `overflow_bytes=0`.

### 4. Confidence field — NOT POPULATED

`capacity_confidence` exists and is populated (`high`/`low`) but the top-level
`confidence` field on each finding is `None`. The `--confidence` CLI filter
probably works off `capacity_confidence` internally, but the output schema
should expose a unified confidence.

### 5. ByteIndexed wrong_bound — still FP

27 `ByteIndexedBm*` findings in v1 were `wrong_bound` (palette index 0-255 vs
4-byte LUT entry). These are still present in v2 as `confirmed-bounded`. They're
FPs — the "guard" is a byte pixel value and the "capacity" is a LUT entry size.
binprobe confuses LUT indexing with buffer overflow.

**Possible fix:** When the "guard" is a byte-range comparison (0-255) and the
"allocation" is a small fixed struct (4-16 bytes), it's likely a lookup table
pattern, not a buffer overflow. Suppress or tag as `suspected`.

## Precision improvement

| Category | v0.6.x | v0.7.0 | Notes |
|----------|--------|--------|-------|
| Known real bugs found | ~20 | ~20 | Same (setHuffTable, setQTables, SplashDecodeGif, ZIP) |
| FPs from longjmp | ~12 | ~8 | -4 (noreturn modeling) |
| FPs from JNI boundary | ~50 | ~29 needs-context + ~160 bounded | Partially fixed — JNI entry points tagged, internal blits not |
| FPs from struct/LUT confusion | ~27 | ~27 | No change — wrong_bound palette still FP |
| FPs from rendering math | ~300 | ~160 bounded + ~160 local | Better categorized but not suppressed |
| **Effective precision** | **~5%** | **~8%** (bounded only) | Improvement, but still low for JVM targets |

## Reproduce

```bash
binprobe scan /usr/lib/jvm/java-25-openjdk-amd64/lib/libjavajpeg.so -o jpeg --json-output
binprobe scan /usr/lib/jvm/java-25-openjdk-amd64/lib/libawt.so -o awt --json-output
binprobe scan /usr/lib/jvm/java-25-openjdk-amd64/lib/liblcms.so -o lcms --json-output
binprobe scan /usr/lib/jvm/java-25-openjdk-amd64/lib/libsplashscreen.so -o splash --json-output
binprobe scan /usr/lib/jvm/java-25-openjdk-amd64/lib/libzip.so -o zip --json-output
```

## Priority for next iteration

1. **Multi-hop call chain** — from Java_* export to sink. Unlocks JNI-aware tier assignment for internal functions. Biggest precision win.
2. **LUT/palette pattern suppression** — byte-indexed lookup tables are not buffer overflows.
3. **min_trigger_value in output** — show the actual minimum input that causes the overflow, not just that it wraps.
4. **Internal-function JNI propagation** — if a non-Java_* function is only reachable from Java_* exports, tag it needs-context.
