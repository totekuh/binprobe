# Limitations

## Capacity linking

Capacity linking is high-confidence only when the destination buffer is genuinely linked to
an allocation (direct return, out-param write, shared struct field, struct field gap,
cross-function alloc map, or interprocedural caller walk). When no link is found the tool
falls back to the single / smallest constant allocation (low confidence) or a stack extent,
so an unlinked capacity can be wrong.

## Call sinks and constant-length stores

Copy *loops* (`STORE` under a CFG back-edge) are not yet detected. Call-based write sinks
and constant-length STORE ops (via the store-extent checker) are covered, but variable-index
array writes (`buf[i] = x`) are not.

## Cross-pointer suppression

For functions with 3+ parameters, the store-extent checker uses a dataflow guard-relevance
check: the guarded parameter's varnodes must appear in the backward slice of at least one
write destination. This correctly suppresses struct field access patterns (guard on input
length, writes to output struct) but also suppresses legitimate constant-length copies where
the guard constrains a sibling parameter that doesn't flow into the write destination. A
ratio filter (extent > guard_min × 16) catches the most extreme cases for copy sinks. The
2-parameter detection path is unaffected.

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

## Reliability

The analysis fails loudly rather than silently. A `*.pcode.json` that cannot be parsed
(schema drift, corruption) is reported to stderr and counted, never dropped; a run where
*nothing* parsed exits non-zero instead of reporting "0 candidates". A decompilation that
produces no functions, or a cached decomp whose function count no longer matches its
manifest, is rejected and re-run. The detector never substitutes a guessed buffer size: an
unknown allocator wrapper whose size cannot be determined, or a comparison whose direction
or operand width is unknown, yields no finding rather than a wrong one.
