# How it works

Detection is **sink-anchored data-flow** over Ghidra SSA high-pcode (the
`*.pcode.json` emitted by `ghidra-decomp --pcode`). For each function:

1. **Find write sinks** — calls to generic copy functions (`memcpy`, `memmove`,
   `copy_from_user`, `__copy_from_user`, `strncpy`, `snprintf`, `fread`, `wmemcpy`,
   `mempcpy`, FORTIFY `__memcpy_chk`/`__recv_chk`/etc., …) whose length operand
   is a positional argument. For product sinks like `fread(buf, size, count, stream)`,
   the effective length is `size × count`; one factor must be a constant.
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

## Detection strategies

Six checkers in two scopes. Sink-level checkers run per-sink (first match wins).
Function-level checkers run once per function, before the sink loop.

**Sink-level (per-sink, first wins):**

- **GuardCapacityMismatchChecker** — a guard exists but admits more bytes than the buffer
  holds. Z3 proves the overflow.
- **UnguardedCopyChecker** — no dominating branch constrains the copy length at all. The
  overflow is trivially real.

**Function-level (once per function):**

- **UnguardedStoreChecker** — gcc-inlined memcpy (direct STORE ops, no CALL sink) where
  the write extent exceeds the struct field capacity from struct_map or field gap.
- **CmdInjectionChecker** — backward-slices the command argument of `system`/`popen`/
  `execve` and reports non-constant origins (CWE-78). Z3 chain liveness validation
  verifies tainted data survives from writer to sink.
- **IntOverflowChecker** — proves multiplication or addition in an allocator's size
  argument can wrap the bitvector width, producing an undersized buffer (CWE-190).
  Handles var*const, var+const, var<<const, and both-variable multiplication.
- **LoopSinkChecker** — detects STORE ops inside loop bodies where data comes from a
  LOAD in the same block (copy pattern) and the loop counter derives from unchecked
  runtime input (CWE-120). Z3-verified loop bounds prove the overflow.

## Capacity linking

A specific allocation is tied to a specific sink buffer through one of:

| Link type | Confidence | How |
|-----------|-----------|-----|
| Direct | high | Destination derives (def-use) from allocation's return value |
| Out-param | high | Allocator returns buffer through pointer argument (Ghidra `INDIRECT` model) |
| Field-matched | high | Allocation stored into struct field the destination is loaded from (order-independent) |
| Stack local (exact) | medium | Stack destination matched to a stack local by exact offset |
| Param-bound | medium | Capacity from a sibling length parameter the function guards the copy against (`f(fd, buf, cap)` idiom) |
| Struct field gap | medium | Byte gap between consecutive PTRADD/PTRSUB offsets on the same base parameter |
| Cross-func field | medium | Allocation indexed by struct-field offset from `alloc_map.json` (ghidra-decomp `--alloc-map`); low unless callgraph-reachable |
| Caller-param walk | medium | Destination traced through function parameters up the callgraph (3 frames max, cycle-safe) |
| Unlinked | low | Single / smallest (min-of-N) constant allocation in the function |
| Stack extent | low | Largest recovered stack-local extent (only when destination is a stack slot) |

Confidence is the ceiling for each tier: a **pointer-slot** downgrade (capacity ≤ the
architecture pointer width, from a stack/struct source, with the destination's def chain
crossing a LOAD) drops any of these to low, and tiers whose links disagree collapse to the
largest candidate at low confidence.
