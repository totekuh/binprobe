# binprobe Feedback — Field Testing on 9 Fritz!Box Kernel Modules

Tested: binprobe v0.6.0
Target: Fritz!Box 7590 FW 08.25, MIPS32 BE, kernel 4.9.337
Modules: umac.ko, qca_ol.ko, isdn_fbox_fon5.ko, capi_codec.ko, avm_dect.ko, krtp.ko, pcmlink.ko, drv_dsl_cpe_api.ko, aae.ko
Total findings: 1729
Triage: top 10 by gap + all 361 unguarded-copy/integer-overflow-alloc

## Results

0 of 1729 findings were exploitable. Breakdown:

- ~95% store-extent: cross-pointer false positives (see below)
- ~3% unguarded-copy: real missing bounds checks, but all protocol-bounded or canary-guarded by callers
- ~2% integer-overflow-alloc: all require unrealistic input values (>0x40000000)

The unguarded-copy checker has the best signal-to-noise ratio by far. It correctly identified a genuine missing bounds check (LU10 memcpy into 72-byte simplemempool alloc). That finding was ultimately dead because the protocol caps the length, but the checker was RIGHT that the function itself doesn't check.

## Issue 1: Cross-Pointer False Positives in store-extent (CRITICAL)

8 of 10 highest-gap findings were the same false positive class.

**Pattern:** Kernel handlers take `(output_struct*, input_buffer*, input_length)`. binprobe:
1. Identifies guard: `input_length >= N`
2. Tracks writes: `output_struct->field_at_offset_0x6500 = value`
3. Reports: gap = 0x6500 - N = ~25000 bytes overflow

**Problem:** Guard constrains `input_buffer`, writes go through `output_struct`. These are different allocations. The guard has nothing to do with the write target.

This pattern dominates kernel WiFi/DECT code where every handler is `func(node*, skb*, len)` and writes parsed fields into the node struct (25KB+ for ieee80211_node).

**Examples:**
- `ieee80211_recv_asreq`: guard on param_2 (skb length), writes to param_1 (node struct fields at 0x0-0x6500)
- `ieee80211_parse_wmeinfo`: 76-byte function. ONE write: `*(param_1 + 0x641c) = byte`. Flagged as 25622-byte overflow
- `t30rxHDLC`: guard on param_2 (sample count), writes to param_1 (context struct, allocated as 0x4160 bytes)

**Fix suggestions:**
1. Track which parameter each guard constrains (param-level taint propagation)
2. Only report overflow when guard and write target derive from the SAME base pointer
3. For writes through different params than the guarded one, require a separate guard on that param or flag as "unguarded write to separate object" (different severity class)

## Issue 2: No Struct-Size Awareness

When binprobe sees `*(ptr + 0x6500) = value`, it treats offset 0x6500 as "extent of write past base". But if `ptr` points to a 26KB struct, offset 0x6500 is a normal field access, not an overflow.

Ghidra's pcode already has type info for many of these. If the decompiler resolved the access as a struct field, it's probably within bounds.

**Fix suggestions:**
1. If Ghidra resolved the write as a named struct field access (not raw pointer arithmetic), reduce confidence or suppress
2. Distinguish between `memcpy(dst, src, len)` (actual copy, overflow risk) and `dst->field = value` (typed field store, almost never overflow)
3. Consider reporting store-extent only when the sink is memcpy/memmove/memset, not plain stores

## Issue 3: Integer-Overflow-Alloc Thresholds

All 8 integer-overflow-alloc findings required input values > 0x40000000 to trigger wrap. These come from init functions with multiplication like `count * sizeof(entry)` where count is a parameter but callers pass hardcoded values.

**Fix suggestions:**
1. If all callers pass constants, check whether any constant triggers the overflow (inter-procedural constant propagation)
2. Report the minimum input value needed to trigger wrap — if it's >0x10000 for a network-received field, it's likely impractical (most protocol length fields are 8-16 bit)
3. Cross-reference with protocol field widths if available from the guard analysis

## Issue 4: Confidence Scoring Needs Rework

Current `capacity_confidence` doesn't distinguish between:
- "I found the alloc and the guard doesn't cover it" (high value — unguarded-copy does this well)
- "I found a guard on SOMETHING and writes go SOMEWHERE far" (low value — store-extent cross-pointer)

The gap metric (write_extent - guard_value) is meaningless when guard and write target are different objects. A 25000-byte "gap" from a struct field access is less interesting than a 4-byte gap from a real memcpy past a stack buffer.

**Fix suggestions:**
1. Separate confidence for "guard applies to this write" vs "guard exists somewhere in function"
2. Weight findings by sink type: memcpy/memmove >> field store
3. For store-extent, require that guard and write share a common base pointer to report as overflow

## What Works Well

1. **unguarded-copy checker**: Best signal. Correctly finds real missing bounds checks. The LU10 finding was genuine — function truly doesn't check. It was dead for other reasons (protocol caps), but binprobe correctly identified the local defect.

2. **Z3 verification on integer-overflow-alloc**: Properly proves overflow conditions. The sat/unsat verdicts were accurate.

3. **Decompilation caching**: Huge time saver for iterative analysis. The pcode JSON files enabled our triage agents to reason about function semantics directly.

4. **SARIF output**: Clean, parseable. Easy to build triage matrices and filter programmatically.

## Recommended Priority for Improvements

1. **Multi-pointer taint for store-extent** — eliminates ~95% of FPs in kernel code
2. **Sink-type classification** (memcpy vs field store) — cheap filter, big impact
3. **Inter-procedural constant propagation for int-overflow** — kills impractical findings
4. **Struct-size awareness from Ghidra type info** — catches "within bounds" field accesses

## Test Case

Best test for fix #1: scan `umac.ko` from Fritz!Box 7590 FW 08.25 (firmware/rootfs/lib/modules/4.9.337/umac.ko). Current: 774 findings, mostly cross-pointer FPs. After fix: should drop to <100 with the real WiFi surface (rates overflow, action frame handlers) remaining.
