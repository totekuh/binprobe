# Field Test: binprobe vs JDK 25 Native Libraries

Real-world evaluation of binprobe against 5 JDK 25 shared libraries (JNI native code
called from Java). Tests done 2026-11-29 during JVM security research project.

## Binaries Scanned

All from `/usr/lib/jvm/java-25-openjdk-amd64/lib/`:

| Binary | Size | Confirmed | FP Rate | Notes |
|--------|------|-----------|---------|-------|
| `libjavajpeg.so` | 53K | 17 | ~70% | Vendored libjpeg 6b (1998) |
| `libawt.so` | 926K | 371 | ~99% | AWT rendering, image processing |
| `liblcms.so` | 25K | 3 | ~100% | lcms2 2.19 color management |
| `libsplashscreen.so` | 52K | 15 | ~80% | GIF/PNG/JPEG splash decoder |
| `libzip.so` | 44K | 5 | ~60% | ZIP/JAR file handling |

Results saved at: `~/bug-bounty/jvm/data/binprobe/binprobe-{awt,jpeg,lcms,splash,zip}/`
Each directory has `candidates.json` and `verified.json`.

## Reproduce

```bash
# Scan each library (JDK 25 on Kali, x86_64)
binprobe /usr/lib/jvm/java-25-openjdk-amd64/lib/libjavajpeg.so -o binprobe-jpeg/
binprobe /usr/lib/jvm/java-25-openjdk-amd64/lib/libawt.so -o binprobe-awt/
binprobe /usr/lib/jvm/java-25-openjdk-amd64/lib/liblcms.so -o binprobe-lcms/
binprobe /usr/lib/jvm/java-25-openjdk-amd64/lib/libsplashscreen.so -o binprobe-splash/
binprobe /usr/lib/jvm/java-25-openjdk-amd64/lib/libzip.so -o binprobe-zip/
```

## What binprobe got RIGHT

Correctly identified the exact vulnerable functions in every library. These mapped 1:1 to
bugs found through weeks of manual source audit + fuzzing + Z3 proofs:

- **libjavajpeg `setHuffTable` 278B overflow** — real bug. hlensLen typo allows
  huffval[256] overflow. binprobe nailed the function name, sink type (store_extent),
  and approximate overflow size.
- **libjavajpeg `setQTables` 203B overflow** — same bug family. Correct.
- **libsplashscreen `SplashDecodeGif` 10634B overflow** — real bugs. 3 distinct ASAN
  crashes (SBackGroundColor OOB, extension block OOB, SAFE_TO_ALLOC integer overflow).
  binprobe identified the right function and magnitude.
- **libzip `newEntry` / `readCEN` int_overflow** — real bug. ZIP64 jlong-to-jint truncation
  causes heap overflow with 4GB+ JAR. Correct identification.
- **liblcms `createNativeTransform` int_overflow** — real arithmetic overflow in
  `size * 2 * sizeof(cmsHPROFILE)`. binprobe correctly identified the multiply.

**Key value:** binprobe correctly prioritized which functions to audit in each library.
Every known bug was flagged. It served as a "where to look" oracle.

## What binprobe got WRONG (and why)

### Problem 1: No JNI boundary awareness (biggest gap)

These libraries are called from Java via JNI. Java-side code validates inputs BEFORE
calling native functions. binprobe sees only the native binary and doesn't know about:

- **Java input validation:** `JPEGHuffmanTable` constructor validates Huffman table
  entries before they reach `setHuffTable`. The 278B overflow is real in the binary but
  unreachable because Java rejects malformed tables. binprobe reports it as exploitable.

- **`GetArrayLength` bounds:** `createNativeTransform` takes a Java array of profiles.
  `GetArrayLength` returns `jsize` (int32). The int_overflow needs >2^30 profiles — Java
  arrays max at ~2^31 entries, but creating billions of ICC_Profile objects is practically
  impossible. binprobe can't know the input is a managed array with realistic bounds.

- **Buffer sizes from Java allocation:** `NewByteArray(n)` allocates exactly `n` bytes in
  Java heap. When a Java-allocated buffer pointer crosses JNI, binprobe sees a raw pointer
  with unknown capacity. All 1-byte `inlined_memcpy` findings (12 of 17 JPEG findings)
  are from this — binprobe estimates struct field size from local context, but the actual
  buffer was allocated in Java with correct size.

**Suggested fix:** When a binary exports `Java_*` JNI symbols, enter a JNI-aware mode:
- Recognize `JNIEnv` call patterns (`GetArrayLength`, `Get*ArrayElements`,
  `GetPrimitiveArrayCritical`, `NewByteArray`)
- Mark values derived from `GetArrayLength` as bounded (non-negative int32)
- Mark buffers from `Get*ArrayElements` as "externally allocated, size from
  GetArrayLength of same array"
- Lower confidence for findings where the only unguarded path requires JNI-provided
  values to be extreme

### Problem 2: No setjmp/longjmp error handler modeling

libjpeg uses `setjmp`/`longjmp` for error handling. `ERREXIT` calls `longjmp`, which
unwinds the stack back to the `setjmp` point and aborts the operation. This means:

```c
if (bad_condition) ERREXIT(cinfo, JERR_BAD_THING);  // longjmp, never returns
// code after here is safe — bad_condition is false
buffer[i] = value;  // binprobe thinks this is reachable with bad_condition=true
```

Every libjpeg finding is guarded by ERREXIT. Z3 formal proof confirmed: OOB requires
`sum(bits) > 256`, but `ERREXIT` at jdmarker.c:469 fires when this happens. binprobe
doesn't model longjmp as "function does not return" so it thinks the post-ERREXIT code
is reachable with the bad values.

**Suggested fix:**
- Detect `setjmp`/`longjmp` and `_setjmp`/`_longjmp` calls
- Model `longjmp` as a no-return path (like `exit`, `abort`)
- When a function calls longjmp under condition X, mark post-call code as "X is false"
- This would eliminate most libjpeg false positives

### Problem 3: Cross-compilation-unit allocation size unknown

The 1B `inlined_memcpy` findings happen because binprobe can't see allocation size when
it's in a different compilation unit or the Java side. It falls back to struct field gap
estimation, which is wrong for dynamically-sized buffers.

The `imageio_fill_input_buffer` finding: writes to `sb->buf[0]` and `sb->buf[1]`. binprobe
estimates `sb->buf` capacity from the struct layout. But `buf` is a pointer to a
Java-allocated buffer whose size is `bufferLength` (set at init time). No overflow.

**Suggested fix:** When allocation size is truly unknown (not linked via any of the 7
capacity linking strategies), report finding at lower confidence with explicit
"allocation-size-unknown" flag. Currently these appear identical to findings where the
allocation IS known and IS too small.

### Problem 4: No library fingerprinting

libjpeg 6b, lcms2, zlib, libpng are vendored everywhere. binprobe re-discovers known
CVEs each time. With 15 splash findings, 12 are known GIF decoder bugs already in NVD.
Time spent triaging known bugs = wasted.

**Suggested fix:** Maintain signatures for common vendored libraries (string constants,
function name patterns, version markers). When detected, cross-reference findings against
known CVEs. Flag "matches CVE-XXXX-YYYY pattern" vs "novel finding."

### Problem 5: Confidence tiers too coarse

Current output: `candidates` (pre-Z3) and `confirmed` (post-Z3). After manual triage of
411 "confirmed" findings across 5 libraries, the actual breakdown:

| Real status | Count | % of "confirmed" |
|-------------|-------|-------------------|
| Known bug, correctly identified | ~20 | 5% |
| Real arithmetic issue, not exploitable (input bounds) | ~15 | 4% |
| FP: JNI boundary not modeled | ~50 | 12% |
| FP: longjmp not modeled | ~12 | 3% |
| FP: allocation size from wrong scope | ~15 | 4% |
| FP: rendering math on validated data | ~300 | 73% |

**Suggested tiers:**

1. **confirmed-bounded** — overflow proven AND allocation size linked AND no external
   input validation possible (pure C, no JNI/IPC boundary)
2. **confirmed-local** — overflow proven within function, allocation linked, but input
   may be validated by caller (current "confirmed")
3. **suspected** — arithmetic overflow exists but allocation size estimated/unknown
4. **needs-context** — finding depends on caller behavior, error handlers, or
   cross-language boundaries

### Problem 6: Caller chain not in output

For each finding, the output has: function name, sink address, guard type, overflow bytes.
Missing: the call chain from exported symbol to vulnerable function. Had to manually trace
`Java_com_sun_imageio_...readImageHeader` → internal setup → `setHuffTable` → sink.

Adding the call path would let a human triager immediately see: "exported JNI function →
3 internal calls → sink" and assess reachability without opening Ghidra.

## libawt: 371 findings need special attention

371 "confirmed" int_overflow findings in libawt. Almost all are rendering arithmetic:
pixel coordinate math, color channel multiplication, dimension calculations. These operate
on image data that's already been decoded and validated by Java-side ImageReader classes.

The pattern: `width * height * bytesPerPixel` can overflow uint32 — but Java's
`BufferedImage` constructor already checks dimensions and throws if allocation would
exceed `Integer.MAX_VALUE`. The native code receives pre-validated dimensions.

This is the worst case for binprobe's current model: hundreds of real arithmetic overflows
that are all unreachable because the managed runtime validates before calling native code.
A JNI-aware mode would eliminate most of these.

## Summary for roadmap

| Improvement | Findings eliminated | Effort estimate |
|-------------|-------------------|-----------------|
| JNI-aware mode | ~365 FPs (90%) | Medium (JNI call pattern matching) |
| longjmp modeling | ~12 FPs (3%) | Small (no-return annotation) |
| Allocation confidence flag | ~15 FPs (4%) | Small (add flag to output) |
| Library fingerprinting | saves triage time | Medium (signature DB) |
| Confidence tiers | better signal | Small (output format) |
| Caller chain in output | saves triage time | Small (already in slice data) |

JNI-aware mode is the single highest-impact improvement for scanning JVM native libraries
and likely generalizes to any managed-runtime FFI boundary (Python C extensions, Ruby
native gems, Node.js native addons, .NET P/Invoke).
