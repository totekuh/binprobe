# Capabilities

## Detection

- **Sink-anchored detection** — starts from write sinks (`memcpy`, `copy_from_user`, `strncpy`, `__memcpy_chk`, ...), not patterns or signatures. Covers libc, kernel copy functions, wide-char, FORTIFY_SOURCE `__*_chk` variants, and `mempcpy`
- **Z3-proven overflows** — every finding is backed by a satisfying assignment, not a heuristic
- **Capacity linking** — ties the destination buffer to its allocation across function boundaries (direct, out-param, field-matched, exact stack local, param-bound, struct field gap, cross-function alloc map, interprocedural caller walk, unlinked fallback, stack extent), with per-tier confidence and a pointer-slot downgrade; see [how-it-works](how-it-works.md#capacity-linking)
- **Unguarded copy detection** — catches missing bounds checks, not just wrong ones; sees through false guards (protocol checks, lower bounds, unevaluable comparisons)
- **Path verification** — simultaneous multi-guard Z3 feasibility check eliminates false positives where individual guards look insufficient but collectively constrain the length
- **Command injection provenance** — backward-slices `system`/`popen`/`execve` args, reports non-constant origins with Z3-verified chain liveness (tainted data must survive from writer to sink)
- **Integer overflow detection** — proves multiplication/addition in allocator size arguments can wrap the bitvector width (CWE-190), producing undersized buffers. Reports minimum trigger value for triage.
- **Loop-copy overflow detection** — STORE ops inside loop bodies with LOAD in same block (copy pattern), unbounded loop counter from runtime input. Z3-verified loop bounds prove overflow. Handles self-loops, multi-STORE bodies, multiple comparison types.

## False positive suppression

- **Cross-pointer FP suppression** — dataflow-based guard relevance for 3+ param functions: backward-slices write destinations and verifies the guarded parameter actually reaches them. Eliminates ~95% of false positives in kernel handler code.
- **Noreturn modeling** — blocks containing noreturn calls pruned from CFG via Ghidra's `has_no_return` flag (ghidra-decomp >= 1.6.2), fixing false dominance from phantom fall-through edges
- **Finding tiers** — 2D confidence matrix (detection_confidence x capacity_confidence) classifies findings into confirmed-bounded / confirmed-local / suspected / needs-context. Unguarded findings with known capacity reach confirmed-bounded (high); without capacity they reach confirmed-local (medium). All CVE ground truth reaches high confidence.
- **Dispatch variable filtering** — equality-only: ordering compares (`INT_SLESS` etc.) are range/bound checks, not switch dispatch. Prevents size-parameter guards from being misclassified as dispatch and skipped.
- **Signed-wrap artifact suppression** — provably non-negative lengths (zero-extended, byte-assembled, or pointer-offset expressions) are bounded by their source width in the solver, preventing false signed-bypass reports.
- **Pointer-slot capacity downgrade** — when a destination's def chain crosses a LOAD (pointer dereference) and the capacity equals the architecture's pointer width, the capacity is likely the pointer's storage size, not the buffer. Confidence downgraded to low.
- **Operand-bounded int-overflow suppression** — when every variable operand in an allocator's size expression can be bounded (strlen of a known-capacity buffer, constants, masked values), and the combined bound is below the bitvector width, the wrap is physically impossible and the finding is dropped.
- **Entry-point reachability filtering** — `--entry-point NAME` restricts findings to functions reachable (forward callgraph walk) from named entry points. Eliminates findings on code paths the attacker cannot reach (outbound handlers, internal utility paths).
- **Self-limiting sink suppression** — sinks that bound writes by their length argument (snprintf, vsnprintf) cannot overflow the destination by definition. The unguarded checker skips these.
- **Value upper bound suppression** — when an unguarded copy's length has a provable static upper bound (zero-extension, AND mask, byte assembly) that fits within the destination capacity, the finding is suppressed.
- **Zero-evidence verifier gate** — unguarded findings with no allocation evidence (alloc_size=0, capacity_source=unknown) stay unconfirmed. Without knowing the buffer size, an overflow cannot be confirmed.

## How Z3 fits in

Most binary analysis tools flag "this looks suspicious" and leave you to figure out if it's real. binprobe uses [Z3](https://github.com/Z3Prover/z3), a formal verification solver, to mathematically prove each finding before reporting it.

Every variable in the binary (copy lengths, guard comparisons, allocation sizes) maps to a fixed-width integer — the same bitvectors the CPU actually computes on. Z3 reasons about these bitvectors the way the hardware would, including overflow and sign behavior. When binprobe finds a bounds check, it asks Z3: "does a concrete input value exist that passes this guard AND exceeds the buffer capacity?" If Z3 says SAT (satisfiable), the overflow is proven and Z3 hands back the exact witness value. If UNSAT, the guard is tight and the finding is dropped.

This matters because:

1. **Signed vs unsigned confusion** — a guard using signed comparison (`<` on a signed int) looks correct but allows negative values that wrap to huge unsigned lengths on the actual `memcpy`. Z3 models both interpretations on the same bitvector and catches the wrap.
2. **Compound guards** — real code has nested `if` chains with AND/OR/NOT conditions. binprobe encodes the full condition tree as a Z3 expression and lets the solver determine whether the length-constraining branch actually fires.
3. **False positive elimination** — all dominating branch conditions between function entry and the sink are encoded as simultaneous Z3 constraints. UNSAT = no feasible execution reaches the sink with an overflowing length, so the finding is dropped.

Z3 is also used for integer overflow proof (CWE-190), chain liveness (command injection taint survival), and loop bound analysis.

The solver runs in QF_BV (quantifier-free bitvector logic) — the fragment that maps directly to machine arithmetic.

## Validation

- **CVE-tested** — 17 real CVEs with 18 pass assertions (CVE-2020-8597 and CVE-2022-27114 each test 2 functions), all at high confidence; 2 xfail (CVE-2015-5297 needs 32-bit build, CVE-2026-53921 coverage gap from store-extent removal): dnsmasq, pppd, wpa_supplicant, BleedingTooth, mwifiex, WavPack, KissFFT, HTMLDoc, libcurl SOCKS5, odhcpd, GoAhead, TP-Link Archer C20, pixman, stb_image_write
- **Multi-arch** — 9 architectures (MIPS LE/BE, ARM, ARM64, x86-64, i686, PowerPC 32, MIPS64, RISC-V 64)
- **SARIF output** — findings drop into code-scanning dashboards and IDEs
- **Caching** — decompilation results cached by SHA-256; re-runs are instant
