# Limitations

## Capacity linking

Capacity linking is high-confidence only when the destination buffer is genuinely linked to
an allocation (direct return, out-param write, shared struct field, struct field gap,
cross-function alloc map, or interprocedural caller walk). When no link is found the tool
falls back to the single / smallest constant allocation (low confidence) or a stack extent,
so an unlinked capacity can be wrong.

## Call sinks, constant-length stores, and loop copies

Call-based write sinks, gcc-inlined memcpy (direct STORE groups, via the unguarded-stores
checker — active but output blanket-filtered by `detector.py` pending FP re-validation), and
copy loops (STORE under a CFG back-edge with LOAD in the same block, via the loop-sink
checker) are covered. Variable-index array writes (`buf[i] = x`) without a copy-loop pattern
are not.

## Cross-parameter guard checking

For functions with 3+ parameters, `param_guards.py` provides `has_cross_param_guard`: it
checks whether a dominating branch on a sibling parameter (e.g. a length argument) constrains
writes through the destination parameter, by verifying the guarded parameter's varnodes appear
in the backward slice of at least one write destination. This is used by
`unguarded_stores.py` to suppress findings where a sibling parameter's guard legitimately
bounds the write extent. The check is structural (no Z3) — it confirms guard relevance via
dataflow, not guard sufficiency.

## Tautological compound guards

When a guard is tautologically false due to interaction with ANOTHER branch (e.g. branch A:
`vallen < len` combined with branch B: `vallen >= len + 256`), the per-branch solver may
still find an apparent upper bound from one of the branches independently. The path_verify
simultaneous encoding catches many of these, but deep compound tautologies with many
branches may still produce false negatives.

## Product sinks require one constant factor

For sinks whose length is a product of two arguments (`fread`, `fwrite`: `size × count`),
one factor must be a constant for the detector to reason about the effective byte count.
When both are variable the sink is skipped.

## Wide-char sinks assume wchar_t = 4

Wide-char sinks (`wmemcpy`, `wmemmove`, etc.) apply a fixed `length_multiplier = 4`
(sizeof wchar_t on Linux ELF). This is correct for glibc/musl targets but wrong for
platforms where wchar_t is 2 bytes (Windows).

## gcc -O0 stack spills

At `-O0`, gcc suppresses register promotion. Allocation return values go through stack
spills (STORE/LOAD pairs) that sever the SSA def-use chain. Capacity recovery falls back
to a 4-byte stack local, and guard linking fails through spills. The e2e suite skips
`-O0` configurations. Fixing this requires STORE/LOAD pair tracking (stack memory SSA).

## Reliability

The analysis fails loudly rather than silently. A `*.pcode.json` that cannot be parsed
(schema drift, corruption) is reported to stderr and counted, never dropped; a run where
*nothing* parsed exits non-zero instead of reporting "0 candidates". A decompilation that
produces no functions, or a cached decomp whose function count no longer matches its
manifest, is rejected and re-run. The detector never substitutes a guessed buffer size: an
unknown allocator wrapper whose size cannot be determined, or a comparison whose direction
or operand width is unknown, yields no finding rather than a wrong one.

## Known coverage gaps

- **CVE-2026-53921** (odhcpd `build_ia`) — cumulative write extent from constant-length
  `memcpy` calls in a loop. No active checker models this pattern; it was previously detected
  by the removed store-extent checker. Currently xfail in the CVE suite.
- **store_group blanket filter** — the UnguardedStoreChecker (`unguarded_stores.py`) runs and
  produces `store_group` candidates, but `detector.py` drops all of them before enrichment.
  The filter was added after a 94% FP rate on the reference driver. The checker's internals
  were rewritten to suppress that FP class (spanning capacity instead of field-gap), but the
  blanket filter remains pending re-validation against the real driver.
