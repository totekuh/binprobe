# Prior Art Analysis: Binary-Level Bounds Check Verification

Survey of tools closest to sem-boundcheck's approach (Ghidra pcode + sink-anchored
dataflow + Z3 bitvector proof of guard-vs-capacity mismatch on stripped kernel binaries).

**Conclusion up front:** no direct competitor does this exact combination. The space is
fragmented — Ghidra+Z3 tools solve reachability, not bounds-check proofs; SMT bounds-check
work targets source code; kernel-driver taint analysis works on LLVM bitcode.

---

## Tier 1: Same tech stack (Ghidra pcode + Z3/SMT)

### BinAbsInspector (Tencent Keenlab)
- **Repo:** <https://github.com/KeenSecurityLab/BinAbsInspector>
- **What:** Abstract interpretation on Ghidra P-code, Z3 as dependency, CWE-119/125/787 checkers
- **Overlap:** Ghidra pcode + Z3, buffer overflow detection
- **How they use Z3:** refinement oracle at CBRANCH — `Optimize` with `MkMaximize/MkMinimize`
  narrows abstract value intervals on each branch edge. Z3 does NOT prove overflows — it
  refines the forward abstract state. Same Z3 surface as us (`BitVecExpr`, `BoolExpr`,
  `Optimize`) but different purpose.
- **CWE-787 logic:** `MemoryCorruption.checkHeapOutOfBound()` — checks
  `ptr.offset < 0 || ptr.offset >= region.size` at every LOAD/STORE/CALL. No sink-anchored
  analysis, no guard-vs-capacity proof. Just "does the abstract pointer exceed its region?"
- **Memory model:** `KSet` (`KSet.java`, 1657 lines) — bounded set of `(region, offset)`
  pairs, goes to TOP when set exceeds K elements. Heap regions keyed by
  `(allocAddress, context, valid)`, default size 100MB (!). 5 region types: Heap, Local
  (stack), Global, Reg, Unique. Pointer arithmetic (INT_ADD) adds offset to each AbsVal in
  the KSet. LOAD reads from region at offset; STORE writes. No struct/field modeling — just
  `(region, offset)` pairs. No out-param handling.
- **Pcode level:** LOW pcode (`PcodeOp` from `getInstructionAt().getPcode()`) — NOT high
  pcode. Each machine instruction decomposed into raw pcode ops at instruction addresses.
  No PTRADD/PTRSUB (high-pcode ops).
- **Z3 integration:** `ConstraintSolver.java` (1221 lines) — encodes ALL pcode ops
  symbolically: every INT_ADD, INT_LESS, BOOL_AND etc. becomes a Z3 constraint added to an
  `Optimize` instance. `solveBounds()` at CBRANCH: asserts condition=true or false, then
  uses `MkMaximize`/`MkMinimize` on every tracked ALoc to compute value intervals on each
  branch edge.
- **Checker architecture:** `CheckerManager.java` — static `Map<String, CheckerBase>`
  (hardcoded, 7 entries). `CheckerBase` abstract class with `abstract boolean check()`.
  Subclasses: CWE78, CWE134, CWE190, CWE367, CWE426, CWE467, CWE676. Memory checks
  (CWE-119/787) are inline in PcodeVisitor forward walk, NOT registered as separate checker.
  No priority/ordering between checkers.
- **Testing:** Pre-compiled binaries checked into repo under
  `src/integration/resources/binaries/ARM32LE/`. Not compiled from source. Integration tests
  assert specific CWE at specific ADDRESS (`toAddr(0x104fc)`) — brittle, hardcoded per arch.
  Unit tests mock Ghidra pcode APIs via mockito.
- **Output:** `CWEReport` logged to Ghidra console via log4j. No JSON export, no SARIF, no
  severity/confidence. Binary: warning or nothing.
- **Architecture:** Java Ghidra plugin, runs inside Ghidra JVM. Not standalone.
- **Borrow potential:** LOW. Their Z3 usage pattern (branch refinement) is interesting
  academically but solves a different problem. Their KSet domain could inspire interval
  tracking if we ever add forward analysis, but we don't need it for sink-anchored work.

### GhiHorn (CMU SEI / Kaiju)
- **Repo:** <https://github.com/cmu-sei/kaiju> (GhiHorn is a Kaiju component)
- **What:** Encodes Ghidra P-code as Constrained Horn Clauses, Z3 Spacer engine solves
  path reachability.
- **How they use Z3:** `Fixedpoint` engine with `fp.engine=spacer`. Each basic block
  becomes a predicate, pcode ops become constraints between predicates. Variables are
  `BitVecSort` (64-bit default), memory modeled as `Array<BV,BV>`. Encodes the ENTIRE
  function CFG, then asks "is goal reachable from start?"
- **Pcode-to-Z3 mapping:** `PcodeExpression.makeOperation()` (`PcodeExpression.java:148-242`)
  — 1:1 mapping of opcodes to `HornExpression` subclasses:
  - INT_ADD → AddExpression, INT_SUB → SubExpression
  - INT_LESSEQUAL → UleExpression, INT_LESS → UltExpression
  - INT_EQUAL → EqExpression, INT_NOTEQUAL → NeqExpression
  - BOOL_AND → BoolAndExpression, BOOL_OR → BoolOrExpression, BOOL_NEGATE → BoolNegExpression
  - INT_ZEXT → ZextExpression, INT_SEXT → SextExpression
  - LOAD → SelectExpression (Z3 Array select), STORE → StoreExpression (Z3 Array store)
  - PTRADD → multiply index × size (but DON'T add base pointer — likely a bug/simplification)
  - Each expression's `instantiate(GhiHornContext ctx)` renders to Z3 `BoolExpr` or `BitVecExpr`
  Essentially the same mapping as our `_z3_compare()` / `_build_condition()` — confirms our
  encoding is on the right track.
- **What they query:** PathAnalyzer (reach address X?) and ApiAnalyzer (call sequence
  A→B→C?). No sinks, no allocations, no guard proofs. Pure reachability.
- **Memory model:** Flat `Array<BitVec, BitVec>`. `ctx.getMemoryExpr()` returns a single Z3
  Array. LOAD = `mkSelect(MEMORY, index_bv)`. STORE = `mkStore(MEMORY, index_bv, value_bv)`.
  No regions, no field identity, no allocation tracking, no concept of buffer sizes at all.
- **Architecture:** Java Ghidra plugin. `HornProgram.java` (22.6K lines),
  `HornFunction.java` (16.8K). Heavyweight. Each basic block becomes a predicate, pcode ops
  become constraints between block predicates. `HornClause.java`: `body ∧ constraints → head`.
  `GhiHornFixedPoint.java` registers relations/facts/rules with Z3 `Fixedpoint`, queries
  reachability to a `GOAL` predicate.
- **Soundness issue:** CAST handling has a FIXME ("need to really think about how to do this
  right") — not fully sound. Treated as COPY.
- **Testing:** Ghidra-coupled tests using `AbstractGhidraHeadedIntegrationTest` +
  `ProgramBuilder`. Closest to our `mkfunc` pattern but tied to Ghidra JVM. GhiHorn tests
  build Horn clause programs, assert Z3 reachability results.
- **Output:** Ghidra GUI shows reachability result (SAT/UNSAT) with path highlighting.
  No file output at all — interactive GUI tool only.
- **Borrow potential:** NONE practically. Their encoding is the same as ours but for a
  different purpose. Their CHC/whole-function approach is overkill for targeted bitvector
  queries. Could theoretically be used for Z3 reachability (is sink reachable from entry
  without crossing noreturn?) but we'd build that as a simple dominance check, not Horn
  clauses.

### cwe_checker (Fraunhofer FKIE)
- **Repo:** <https://github.com/fkie-cad/cwe_checker>
- **What:** Rust-based, lifts via Ghidra into own IR, forward abstract interpretation.
- **Z3 usage:** ZERO. No SMT solver anywhere in the codebase (`grep -r z3/Z3/solver/smt`
  returns nothing). Purely abstract interpretation with interval domains and pointer tracking.
- **CWE-119 logic:** Forward interprocedural fixpoint over Pointer Inference results.
  Tracks per-object lower/upper bounds as `BitvectorDomain` intervals. On every memory
  access: checks `offset < lower || offset + size > upper`. Bounds computed lazily via
  `compute_bounds_of_id()`. Heap objects: bounds from `malloc_tid_to_object_size_map`.
  Stack: bounds from `FunctionSignature.get_stack_params_total_size()`. After first OOB
  warning for an object, bound is set to `Top` to suppress duplicate warnings.
- **Known weakness (documented FIXME):** Cannot resolve objects returned from non-standard
  allocator wrappers — path-hint-based interprocedural size resolution was disabled due to
  state explosion. Can only resolve parameter objects, NOT objects returned from called
  functions (except standard allocators). This is exactly where our INDIRECT-based out-param
  detection wins.
- **IR transformation pipeline:** Transforms Ghidra pcode JSON into own IR via two phases.
  Phase 1 (pcode-to-IR, `ghidra_pcode/ir_passes/`):
  1. `SingleTargetIndirectCallsPass` — replaces CallInd with known single target by direct
     Call. Irrelevant to us (high pcode already resolves).
  2. `ReorderFnBlocksPass` — entry block first. Irrelevant (our `_entry_block` finds by addr).
  3. `ReplaceCallsToExtFnsPass` — rewrites PLT/GOT thunks to direct extern calls. Irrelevant
     (high pcode already resolves).
  4. `SubregisterSubstitutionPass` (`subregister_substitution.rs`) — EAX/AH/AL → SUBPIECE/PIECE
     of RAX. Irrelevant for high pcode (SSA eliminates register aliasing).
  5. `InliningPass` — duplicates blocks shared between functions. Irrelevant (our pcode JSON
     is per-function, blocks already contained).
  6. `NoreturnExtFunctionsPass` — rewrites return targets of calls to noreturn functions
     (exit, panic) to artificial sink blocks. MARGINALLY RELEVANT — we don't handle noreturn.
     If a function calls panic() before the copy, the copy is dead code but we'd still analyze
     it. Not a correctness issue (extra false positives at worst).
  7. `RemoveEmptyFunctionsPass` — drops zero-block functions. Irrelevant (we skip no-ops).
  8. `PatchCfPass` — fixes CFG edges (retargets bad jumps, adds missing return fallthrough).
     Irrelevant (high pcode has well-formed succ/pred).
  9. `EntryPointsPass` — validates program entry points. Irrelevant.
  Phase 2 (optimization, `project/ir_passes/`):
  1. `IntraproceduralDeadBlockElimPass` — stub, currently a NO-OP in their code.
  2. `InputExpressionPropagationPass` — forward gen-kill DFA, inlines temporaries. Irrelevant
     for high pcode (SSA, decompiler already propagated).
  3. `TrivialExpressionSubstitutionPass` — `a XOR a` → 0, `a OR 0` → a. Irrelevant (Ghidra
     decompiler simplifies these).
  4. `DeadVariableElimPass` — backward liveness, removes dead stores. Irrelevant for SSA.
  5. `ControlFlowPropagationPass` — simplifies same-condition branch chains, removes trivial
     jump-only blocks. Low relevance (high pcode collapses most via MULTIEQUAL).
  6. `StackPointerAlignmentSubstitutionPass` — `SP & 0xFFFFFFF0` → `SP - offset`. Low
     relevance (we use storage.kind == "stack" and local variable extents).
  **Bottom line on IR normalization:** almost none apply to high pcode. The big passes exist
  because cwe_checker works on LOW pcode (pre-SSA, pre-optimization). High pcode from Ghidra
  has already been through the decompiler's own optimization pipeline.
- **Memory model:** `MemRegion<DataDomain>` — `BTreeMap<i64, DataDomain>` mapping signed
  offsets to values. Arc-wrapped for cheap clone. Can handle negative stack offsets natively.
  `DataDomain<IntervalDomain>` = map of `AbstractIdentifier → offset_interval` + optional
  absolute value + top flag. Pointer semantics: arithmetic propagates offsets, non-pointer
  ops strip the base ID. `AbstractIdentifier` = `(time_tid, AbstractLocation, path_hints)`.
  `AbstractMemoryLocation` is RECURSIVE: `Location{offset, size}` |
  `Pointer{offset, target: Box<AbstractMemoryLocation>}` — models chained dereferences
  (`reg → offset → ptr → offset → value`). This is their version of struct field modeling.
  Offsets within memory objects serve as implicit field identifiers. The recursive structure
  tracks multi-level indirection — interesting for deeply nested structs.
- **Checker architecture:** `cwe_module!` macro (`checkers.rs:63-91`) generates a
  `pub static CWE_MODULE: CweModule` with name, version, function pointer. Discovery is NOT
  auto-discovery: `get_modules()` is a manually maintained `vec![]` of 19 `&CWE_MODULE`
  references (`checkers.rs:101-123`). Same manual list as us. Checker signature:
  `fn(&AnalysisResults, &serde_json::Value, &debug::Settings) -> WithLogs<Vec<CweWarning>>`.
  Dependencies via `AnalysisResults` builder pattern — optional fields
  (`pointer_inference`, `function_signatures`, `string_abstraction`) that are `None` until
  computed. Pipeline computes them in order, each checker reads what it needs. No explicit
  dependency declaration. No chaining (checkers run independently). `MODULES_LKM` array
  lists 10 of 19 checkers that apply to Linux kernel modules.
- **Dataflow:** Full interprocedural fixpoint with `CallFlowCombinator` — at call sites,
  splits state into call-stub (intraprocedural skip) and interprocedural-flow (into callee),
  merges at return. Both forward AND backward interprocedural engines. Backward one used by
  taint analysis (CWE-78). `compute_with_max_steps(max_steps)` — each node visited at most
  N times (default 20). `widening_hints` on intervals guide abstract-domain widening.
- **Multi-arch:** Architecture-agnostic via own IR. Stack pointer register per arch.
  Calling conventions from Ghidra metadata.
- **CWE coverage (all 19 modules):**
  - CWE-78: OS command injection (taint)
  - CWE-119/125/787: buffer overflow (interval bounds check)
  - CWE-134: format string
  - CWE-190: integer overflow (would benefit from Z3)
  - CWE-215: information exposure through debug info
  - CWE-243: chroot without chdir
  - CWE-252: unchecked return value
  - CWE-332/338: weak PRNG
  - CWE-367: TOCTOU
  - CWE-416: use after free
  - CWE-426: untrusted search path
  - CWE-467: sizeof on pointer type
  - CWE-476: null pointer dereference
  - CWE-560: umask with chmod semantics
  - CWE-676: use of dangerous functions
  - CWE-782: exposed IOCTL handler
  - CWE-789: uncontrolled memory allocation (would benefit from Z3)
  CWEs that could benefit from our Z3 approach: CWE-190 (integer overflow — same bitvector
  arithmetic), CWE-789 (excessive allocation — same capacity reasoning), CWE-78 (command
  injection — sink-anchored + Z3 could prove unsanitized flow).
- **Testing (most mature of all tools):** Multi-arch from C source: compile each test `.c`
  file to 12 architectures × 2 compilers (gcc + clang) via SCons + Docker with
  cross-compilers. Same C source → `build/cwe_119_mipsel_gcc.out`,
  `cwe_119_arm_clang.out`, etc. Compile from source, never ship binaries. Acceptance test
  harness (`test/src/lib.rs`): `CweTestCase` struct with
  `(cwe, architecture, compiler, check_name, skipped)`. Each test runs full CLI on compiled
  binary and counts expected CWE warnings by string match. Architecture-specific skip list
  for known failures. LKM samples (`test/lkm_samples/`) for kernel module testing.
  No CVE ground truth, no FP tracking, no benchmarks.
- **Sinks/extern functions tracked:**
  - Copy/string: memcpy, memmove, memset, strcpy, strncpy, strncat, strcat, sprintf,
    snprintf, vsprintf, vsnprintf, stpcpy, stpncpy, wmemcpy, wmemmove, wmemset, wcscpy,
    wcsncpy, wcscat, wcsncat
  - I/O: recv, recvfrom, read, write, sendto, fread, fwrite, fgets, gets, gets_s
  - Other: realpath, getwd, memcmp, strncmp, strncasecmp (read OOB, different bug class)
  - Allocators: malloc, calloc, realloc, xmalloc (CWE-190 only). NO kernel allocators.
- **Output:** `CweWarning` struct — `{name, version, addresses[], tids[], symbols[],
  other[][], description}`. JSON array or plain text to stdout. No SARIF. No severity
  scoring (all warnings treated equal). Deduplication via `DeduplicateCweWarnings` trait:
  `deduplicate_first_address` (keep first per address) or `deduplicate_addresses` (keep
  first per full address set). No FP suppression, no allowlists, no user annotations.
- **Borrow potential:** MEDIUM (partially harvested).
  - ~~I/O sinks (recv, read, fread, fgets)~~ — **DONE** (recv, recvfrom, read, pread, fgets,
    write, send, sendto + stpncpy, vsnprintf, vsprintf). fread/fwrite still TODO.
  - ~~Multi-arch test matrix~~ — **DONE** (MIPS + ARM). Still fewer than their 12 archs.
  - CWE roadmap — CWE-190 and CWE-789 are natural Z3 fits for us
  - Noreturn handling — only relevant normalization pass for our pipeline (TODO)

---

## Tier 2: Same problem, different level/method

### Karonte (UCSB, IEEE S&P 2020)
- **Repo:** <https://github.com/ucsb-seclab/karonte>
- **What:** angr-based symbolic taint across multiple firmware binaries.
- **Overflow detection (`tool/bf/bug_finder.py`, `tool/bf/sinks.py`):** Forward taint
  propagation from "data key" sources (network/IPC strings) using angr symbolic execution.
  At each basic block (`_check_sink`), checks if next step lands on a sink address. Calls
  per-sink handler:
  - `memcpy`: alerts if length arg (arg2) is tainted — that's it. No capacity check, no
    guard proof, no allocation linking.
  - `strcpy`: alerts if `src.cardinality >= dst.cardinality` — heuristic buffer size
    estimation, not proven.
  - `sprintf`: sums format-string arg sizes, compares to dest size estimate.
- **Sinks:** `SINK_FUNCS = [strcpy, sprintf, fwrite, memcpy]` +
  `find_memcpy_like()` (pattern-matches unlisted memcpy-like functions). Significantly
  narrower than our 19-entry SINK_SPECS.
- **Guard handling:** `_is_any_taint_var_bounded()` — if a tainted var appears in ANY
  comparison (eq/le/ne/SLE/SGT/ge) against a concrete value, the var is UNTAINTED
  (considered bounded). No proof the bound is correct — just removes taint. This means a
  `n <= 999999` guard on a 16-byte buffer would suppress the finding entirely.
- **Buffer size estimation:** `core_taint.safe_load(path, reg, estimate_size=True)` — angr
  estimates buffer size from symbolic state via cardinality. No allocation-site linking, no
  field-matching, no out-param recovery.
- **Multi-binary (the real value):**
  - `BorderBinariesFinder` (`tool/bbf/border_binaries_finder.py`) — identifies binaries that
    parse external input (network keywords like "Content-Length") using string cross-refs +
    DBSCAN clustering.
  - `BinaryDependencyGraph` (`tool/bdg/`) — parent/child binaries linked by shared data keys
    (env vars, files, sockets, IPC). Taint propagates across binary boundaries through shared
    communication channels.
  - This is Karonte's unique contribution. Single-binary analysis is weak; value is entirely
    in cross-binary taint propagation.
- **SMT/claripy usage:** Claripy used implicitly through angr's symbolic execution (not
  direct Z3 queries). No targeted bitvector proofs.
- **Architecture:** Full angr symbolic execution per function. 5min timeout × 2 tries. Heavy.
  Pipeline: `BorderBinariesFinder` → `BinaryDependencyGraph` → `BugFinder`.
- **Dataflow:** `interfunction_level` depth limit controls how many call levels to follow.
  `_follow_call()` follows only if any parameter is tainted AND depth allows.
  `_is_summarized()` skips known-modeled functions.
- **Testing:** ZERO test infrastructure. No test directory, no unit tests, no integration
  tests, no test binaries. README mentions evaluating on real firmware but no reproducible
  suite.
- **Output:** `report_alert(type, binary_name, path, address, ...)` — callback-based, default
  is `print(args)`. Type is 'sink' or 'loop'. No SARIF, no JSON, no dedup, no severity.
- **Borrow potential:** LOW for core detection (strictly weaker). MEDIUM for multi-binary
  concept if we ever chain across firmware images. Their border-binary concept (finding
  which binaries parse external input, linking through shared data keys) is the right
  architectural starting point for multi-binary work.

### DR. CHECKER / Suture (USENIX Security 2017)
- **What:** Source/sink taint on Linux kernel drivers, flow/context/field-sensitive
- **Difference:** LLVM bitcode (needs source), no SMT, no guard proof
- **Borrow potential:** Their field-sensitivity model, kernel-specific source/sink taxonomy.
  Academic standard reference for kernel driver taint analysis.

### CodeQL kernel queries (GitHub Security Lab)
- **What:** Source-level queries flagging copy_from_user without bounds check. Closest in
  *spirit* to our guard-vs-length linking: a query that flags copy_from_user calls whose
  length lacks a bounds check, using range analysis on the size argument.
- **Difference:** Source-level only (needs compilable/queryable source), no SMT, no
  decompiled-binary target.
- **Borrow potential:** Their query patterns for kernel-specific bug classes.

---

## Tier 3: Related but different problem

### BOIL (binary buffer-overflow-inducing loops)
- **What:** Lightweight static analysis on real x86 binaries for "buffer-overflow-inducing
  loops." Explicitly argues that treating known library calls as sinks misses bugs
  introduced by loop-based copies rather than library calls.
- **Relevance:** Directly maps to our deferred "loop sinks" item. The loop_header and
  back_edges data already exists in our pcode schema (block.loop_header, block.back_edges).
- **Borrow potential:** Their loop-bound analysis technique.

### Clone-Hunter (MAPL 2018, GWU)
- **What:** Uses binary symbolic execution to prove array bounds checks REDUNDANT (so they
  can be removed) — the inverse problem (proving a check is unnecessary rather than proving
  it's wrong/insufficient).
- **Relevance:** Nearest "prove something about binary bounds check with solver" paper. Same
  domain (binary-level, solver-based, bounds-check reasoning) but opposite direction.

### Zorya (arXiv 2605.03492)
- **What:** Concolic execution lifting x86-64 to Ghidra P-code, Z3 maintains symbolic state.
  Targets nil derefs, integer overflow, index-out-of-bounds, panic-reachability — explicitly
  not buffer overflow.
- **Relevance:** Example of "Ghidra pcode + Z3" at production quality. No sink-anchored
  backward trace.

### Range analysis for binaries (U. Kent)
- **What:** Binary-level range analysis for flagging possible out-of-bounds array indices
  without SMT. A non-solver alternative at the same level (binary) we work at.

### BASICS (arXiv 2511.19670)
- **What:** Model checking + concolic execution for STACK buffer overflows in compiled C
  binaries, with auto-patching. Different bug class (stack, not heap-alloc/guard mismatch).
  Compares against cwe_checker.

---

## Head-to-head: what we do better vs what they do better

### We do better than ALL of them at:

| Capability | sem-boundcheck | Best competitor |
|---|---|---|
| Capacity linking (direct/out-param/field-matched) | 3-tier system, handles wrapper allocators | BinAbsInspector: allocation-site only. cwe_checker: can't resolve wrappers (disabled FIXME). Karonte: no allocation linking at all |
| Guard-vs-capacity arithmetic proof | Z3 bitvector, concrete witness value | None — nobody proves the guard is wrong. BinAbsInspector checks ptr vs region. cwe_checker checks offset vs bound. Karonte checks "is length tainted?" |
| Signed-guard wrap detection | Z3 models signed comparison + unsigned overflow natively | Nobody else models this |
| OR/AND compound guard handling | Z3 encodes BOOL_AND/BOOL_OR/BOOL_NEGATE natively | Nobody else reasons about compound guards |
| Unguarded copy detection | Set-intersection checker (guard slice ∩ length slice) | cwe_checker detects OOB on access, not specifically unguarded copies |
| Works on stripped .ko, standalone CLI | Python + ghidra-decomp, no Ghidra GUI needed | BinAbsInspector/GhiHorn: Ghidra plugins only |
| SARIF output | Yes, SARIF 2.1.0 | Nobody else has SARIF |
| Concrete witness values | Z3 returns exact overflow length | Nobody else provides proof artifacts |
| Confidence scoring | high/low capacity confidence | Nobody else has confidence levels |
| Kernel allocator coverage | 33 allocators (kmalloc, devm_*, skb, vmalloc) | Nobody tracks kernel allocators |
| Kernel-specific sinks | copy_from_user, copy_to_user, strscpy, strlcpy, strlcat | Nobody else tracks these |

### They do better than us at:

| Capability | Best competitor | sem-boundcheck gap |
|---|---|---|
| Multi-CWE coverage | cwe_checker: ~15 CWEs (78, 119, 134, 190, 252, 416, 476, 676, 782, 789...) | We do CWE-787 only |
| Multi-arch support | cwe_checker: 12 architectures × 2 compilers tested | We test MIPS + ARM (pcode is arch-agnostic; confirmed working on ARM) |
| Multi-binary analysis | Karonte: cross-binary taint via border-binary + BDG | Single binary only |
| Forward whole-program analysis | BinAbsInspector: checks every LOAD/STORE in function | We only check at named copy sinks (misses `buf[i] = x` indexing) |
| Interprocedural analysis | cwe_checker: forward+backward interprocedural fixpoint; BinAbsInspector: k-CFA context sensitivity | We stop at CALL boundaries in backward_slice |
| Community / maturity | cwe_checker: active project, documented, multi-contributor | Solo project |
| Loop-based overflows | BOIL (research) | Deferred |

---

## Deep-dive: sink and allocator spec comparison

### Functions THEY track that we DON'T:

| Function | Tool | Why it matters | Status |
|---|---|---|---|
| `recv(fd, buf, len, flags)` len=arg2 | cwe_checker | Network input into buffer — real overflow vector | **DONE** |
| `recvfrom(fd, buf, len, flags, ...)` len=arg2 | cwe_checker | Same, with source address | **DONE** |
| `read(fd, buf, count)` count=arg2 | cwe_checker | POSIX read into buffer | **DONE** |
| `fread(buf, size, count, stream)` size*count | cwe_checker, Karonte | Buffered I/O into buffer | TODO (needs product) |
| `fgets(buf, size, stream)` size=arg1 | cwe_checker, BinAbsInspector | Line input into buffer | **DONE** |
| `fwrite(buf, size, count, stream)` | cwe_checker, Karonte | Reads source buffer (read OOB) | TODO (needs product) |
| `vsnprintf` / `vsprintf` | cwe_checker | Varargs printf variants | **DONE** |
| `wmemcpy` / `wmemmove` / `wmemset` | cwe_checker CWE-676 | Wide-char variants (niche) | **DONE** |
| `wcscpy` / `wcsncpy` / `wcscat` / `wcsncat` | cwe_checker CWE-676 | Wide-char string ops (niche) | **DONE** |
| `stpcpy` / `stpncpy` | cwe_checker CWE-676 | Return pointer to end | **DONE** |
| `realpath` | cwe_checker CWE-676 | Writes to buffer (PATH_MAX) | TODO |
| `getwd` | cwe_checker CWE-676 | Deprecated, writes to buffer | TODO |

Also added beyond cwe_checker's list: `pread`, `pread64`, `write`, `send`, `sendto`
(with SINK_DEST for read-direction sinks).

### Functions WE track that NOBODY else does:

| Function | Notes |
|---|---|
| `copy_from_user` / `_copy_from_user` / `copy_to_user` | Kernel-specific copy sinks |
| `strlcpy` / `strlcat` / `strscpy` | BSD/kernel string ops |
| `__memcpy` / `__memmove` / `_memcpy` / `_memmove` | Compiler internal variants |
| `kmalloc` / `kzalloc` / `kcalloc` / `krealloc` / `kvmalloc` / `kvzalloc` / `kvmalloc_node` | Kernel heap allocators |
| `devm_kmalloc` / `devm_kzalloc` / `devm_kcalloc` / `devm_kmalloc_array` | Managed device allocators (shifted arg indices) |
| `alloc_skb` / `dev_alloc_skb` / `__alloc_skb` | Network buffer allocators |
| `vmalloc` / `vzalloc` / `vmalloc_node` | Virtual memory allocators |

### Allocator coverage comparison:

| Category | Us | cwe_checker | BinAbsInspector | Karonte |
|---|---|---|---|---|
| Standard libc (malloc, calloc, realloc) | Yes | Yes | Yes (5 functions) | Zero |
| posix_memalign | Yes | No | No | No |
| Kernel kmalloc family | 15+ entries | Zero | Zero | Zero |
| devm_* managed allocators | 4 entries, shifted arg indices | Zero | Zero | Zero |
| skb allocators | 3 entries | Zero | Zero | Zero |
| vmalloc family | 3 entries | Zero | Zero | Zero |
| xmalloc | No | CWE-190 config only | No | No |

Arg index agreement: everyone agrees memcpy length = arg2, snprintf size = arg1. No
discrepancies found.

---

## Deep-dive: memory and pointer modeling

### Our approach (pointers.py, capacity.py):
- `resolve_pointer(vn)` → `(base_key, offset)` folding add/sub offsets through
  PTRADD/PTRSUB/INT_ADD/INT_SUB. Stops at LOAD/CALL, returning opaque marker.
- `dest_fields(dest_vn)` → set of struct fields the dest buffer may be loaded from.
- Three-tier capacity linking: direct (def-use from alloc return), out-param (INDIRECT at
  call address), field-matched (allocation_fields ∩ dest_fields, order-independent).

### How others compare:

**BinAbsInspector:** No struct/field modeling. Pointers are `(region, offset)` pairs. If a
pointer goes through struct field store+load, the forward abstract state tracks value through
the region, but no explicit field identity. No out-param handling. CALL returns modeled
per-function (MallocFunction etc.) but only for return values.

**cwe_checker:** Recursive `AbstractMemoryLocation` = `Location{offset, size}` |
`Pointer{offset, target: Box<AbstractMemoryLocation>}`. Models CHAINED dereferences:
`reg → offset → ptr → offset → value`. This is their version of struct field modeling — the
recursive structure tracks multi-level indirection. `path_hints` on `AbstractIdentifier`
track interprocedural call chains to disambiguate objects across call sites. HOWEVER, they
can't use this for capacity linking — their out-param resolution was disabled (FIXME, state
explosion). We solved this with a simple INDIRECT check.

**GhiHorn:** Flat `Array<BV,BV>`. Single memory, no regions, no fields, no allocation
tracking. PTRADD encodes as `index * element_size` but doesn't add base pointer — likely
a simplification or bug.

**Karonte:** angr SimMemory — fully symbolic, each address is a claripy bitvector. Buffer
size estimated from symbolic state cardinality (`safe_load(..., estimate_size=True)`). No
allocation-site linking, no field-matched linking, no out-param detection.

### What nobody does that we do:
1. **Field-matched capacity linking** (store-into-field ∩ load-from-field) — unique to us.
   The reference-bug shape where alloc is textually AFTER the sink. Order-independent.
2. **Out-param detection via INDIRECT** — unique to us. cwe_checker tried, gave up.
3. **resolve_pointer structural base+offset folding** — simple but effective for the
   patterns that matter.

### Borrowable:
- **cwe_checker's recursive AbstractMemoryLocation** for multi-level indirection
  (`s->inner->buf`). Our resolve_pointer stops at the first LOAD. Following through one
  additional dereference level would catch deeper struct nesting. Medium value — most kernel
  driver patterns are single-level, but multi-level does appear.
- **cwe_checker's signed-offset MemRegion** (`BTreeMap<i64>`) — cleaner for negative stack
  offsets. Not a correctness gap.

---

## Deep-dive: dataflow analysis

### Our approach (dataflow.py):
- `backward_slice(vn)` → reachable varnodes + constants. Walks SSA def-chain through
  CAST/COPY/PTRADD/MULTIEQUAL/etc. uniformly. `opaque` set stops walk at given opcodes.
  `SliceTooLarge` at max_ops=4000 cap. No interprocedural analysis — stops at CALL.
  Visited set prevents cycles in MULTIEQUAL (phi nodes).

### How others handle interprocedural:

**cwe_checker:** Full interprocedural fixpoint with `CallFlowCombinator`. At call sites,
splits state into call-stub (intraprocedural skip) and interprocedural-flow (into callee),
merges at return. Both forward AND backward interprocedural engines. Backward one used by
CWE-78 taint analysis.

**BinAbsInspector:** k-CFA context sensitivity via call strings (`callStringK` config param).
At CALL, creates new Context with appended call-site address. Distinguishes same function
called from different call sites.

**Karonte:** `interfunction_level` depth limit controls how many call levels to follow.
`_follow_call()` follows only if parameter is tainted AND depth allows.
`_is_summarized()` skips known-modeled functions.

**GhiHorn:** Full CFG encoding — calls are just edges in Horn clause graph. Z3 Spacer
handles interprocedural reasoning implicitly.

### Our gap:
We stop at CALL in backward_slice. If a guard constant flows through a helper function
return (`bound = get_max_size(); if (n <= bound)`), we miss it. The slice hits CALL and
stops, never seeing the constant inside `get_max_size()`.

**Practical impact:** LOW — Ghidra's high pcode decompiler often inlines simple constant
returns. But not always (non-inlined helpers in separate compilation units, wrapper functions
that compute bounds from config). A limited interprocedural extension — following CALL return
values one level deep when callee is a small leaf function with constant return — would catch
these. Medium effort.

### Phi nodes / MULTIEQUAL:
- cwe_checker: merge at join points via `merge()` trait method (lattice join). No special
  phi handling — their IR uses explicit assignments, not SSA phi.
- BinAbsInspector: KSet merge (union of value sets, TOP if overflow).
- Us: walk ALL inputs of MULTIEQUAL uniformly — correct for backward slicing.

### Widening / termination:
- cwe_checker: `max_steps` per node (default 20), `widening_hints` on intervals.
- BinAbsInspector: KSet TOP as implicit widening.
- Us: `SliceTooLarge` at 4000 ops — simple, effective for backward slicing on SSA DAG (no
  fixpoint computation needed).

### Recursion:
- cwe_checker: max_steps prevents infinite loops; recursive calls produce call_stub.
- BinAbsInspector: fixed-length call string cycles back to same context.
- Karonte: depth limit + 5min timeout.
- Us: N/A — we don't follow calls. Visited set handles MULTIEQUAL cycles.

---

## Deep-dive: output and reporting

### Our approach:
- `candidates.json` — all candidates with capacity, guard const, gap, confidence, Z3 status
- `verified.json` — split into confirmed/unconfirmed with Z3 witness dicts
- `results.sarif` — SARIF 2.1.0 (confirmed → error results)
- Deduplication: `_dedup_sort` by function+sink+capacity
- Confidence: high/low based on capacity linking tier

### How others compare:
- **cwe_checker:** JSON array of `CweWarning` or plain text. No SARIF, no severity scoring.
  Dedup via `deduplicate_first_address` / `deduplicate_addresses` traits. No FP suppression.
- **BinAbsInspector:** `CWEReport` to Ghidra console via log4j. No JSON, no SARIF, no
  severity. Binary: warning or nothing.
- **Karonte:** `print(args)` callback. No JSON, no SARIF, no dedup, no severity.
- **GhiHorn:** GUI display (SAT/UNSAT + path highlighting). No file output at all.

### Verdict: we win comprehensively.
Only tool with SARIF. Only tool with concrete witness values. Only tool with confidence
scoring. Only minor idea from competitors: cwe_checker logs dropped duplicates during dedup
(we silently drop them) — could add for debug visibility.

---

## Deep-dive: testing strategies

### Our approach:
- **Unit:** pure-python, every Func built in-memory with mkfunc. 125 tests. No Ghidra,
  Docker, or binary needed. Split by concern under 400-line rule.
- **E2e:** cross-compile authored C cases to MIPS:LE:32 and ARM:LE:32 shared objects in
  Docker, run real ghidra-decomp + detect + Z3 pipeline. 49 cases per arch (35 pos, 14 neg).
  Compile from source, binaries are build artifacts. Parameterized by arch with per-arch
  skip list support.

### How others compare:

**cwe_checker (most mature):**
- Multi-arch from C source: compile each test to 12 architectures × 2 compilers (gcc +
  clang) via SCons + Docker. Same C source → `build/cwe_119_mipsel_gcc.out`,
  `cwe_119_arm_clang.out`, etc. Never ship binaries.
- Acceptance harness: `CweTestCase` struct with `(cwe, architecture, compiler, check_name,
  skipped)`. Full CLI run, counts expected warnings by string match.
- Architecture-specific skip list for known failures — pragmatic.
- LKM samples for kernel module testing.
- No CVE ground truth, no FP tracking, no benchmarks.

**BinAbsInspector:**
- Pre-compiled binaries checked into repo. NOT compiled from source.
- Integration tests assert CWE at specific ADDRESS — brittle, hardcoded per arch.
- Unit tests mock Ghidra pcode APIs via mockito.
- Strictly inferior to compiling from source.

**Karonte:** ZERO test infrastructure. No tests at all. README mentions evaluations on real
firmware but nothing reproducible.

**GhiHorn/Kaiju:** Ghidra-coupled tests via `ProgramBuilder`. Closest to our mkfunc pattern
but tied to Ghidra JVM. Not transferable.

### Our gaps:
1. ~~**Multi-arch testing**~~ — **DONE.** MIPS + ARM in Docker e2e, parameterized by arch
   with ARCH_SKIP set for per-arch exceptions. Still fewer than cwe_checker's 12 archs but
   covers the two most common firmware targets.
2. **Multi-compiler** — gcc AND clang produce different pcode shapes. We only test gcc.
3. **CVE ground truth** — nobody does this. Testing against known-vulnerable binaries with
   real CVEs (we have the MediaTek driver + CVE landscape doc) would be strongest validation.
4. ~~**Architecture-specific skip lists**~~ — **DONE.** ARCH_SKIP set in test_e2e.py.

---

## Concrete things worth borrowing (prioritized)

**High value, low effort:**
1. ~~**I/O sinks**~~ — **DONE.** recv, recvfrom, read, pread, pread64, fgets, write, send,
   sendto added with correct SINK_DEST. Also stpncpy, stpcpy, vsnprintf, vsprintf. Unit +
   e2e tests for all. fread/fwrite still TODO (need product logic like kcalloc).
2. ~~**Noreturn filter**~~ — **SKIPPED.** If code survived compilation after a "noreturn"
   call, it's in the binary for a reason: compiler didn't know it was noreturn, or the
   function isn't truly noreturn (custom panic wrappers, overridden exit). Suppressing
   findings on reachable code is worse than an extra finding on dead code. Compilers already
   eliminate dead code after known noreturn calls.
3. ~~**Wide-char sinks**~~ — **DONE.** wmemcpy, wmemmove, wmemset, wcsncpy, wcsncat
   (length=arg2) + wcscpy, wcscat (None, NUL-terminated). Unit tests for all 5
   length-bearing sinks, e2e positives (sink_wchar.c) + negative (neg_wmemcpy_exact).

**High value, medium effort:**
4. ~~**Multi-arch e2e testing**~~ — **DONE.** MIPS + ARM in Docker, parameterized by
   BINPROBE_E2E_ARCHS. Confirmed working on ARM with all 5 test cases passing.
5. **CWE-190 checker (integer overflow)** — Z3 proves `count * elem_size` wraps past
   allocation. Same bitvector arithmetic. New Checker subclass.

**Medium value, medium effort:**
6. **Multi-level pointer resolution** — extend resolve_pointer to follow through one
   additional LOAD for nested struct patterns (`s->inner->buf`). Inspired by cwe_checker's
   recursive AbstractMemoryLocation.
7. **Limited interprocedural backward slice** — follow CALL return values one level deep
   when callee is a small leaf function with constant return. Catches guard constants from
   helper functions.
8. **CVE ground truth testing** — test against known-vulnerable binaries (MediaTek driver
   CVEs). Nobody else does this — would be strongest validation in the field.

**Medium value, high effort:**
9. **CWE-789 checker (excessive allocation)** — same capacity reasoning, inverse direction.
   `malloc(user_input)` with no upper bound.
10. **Loop sinks** — STORE under back-edge. Study BOIL paper first. Loop_header and
    back_edges already in our pcode schema.
11. **Multi-binary linking** — Karonte's border-binary concept. Shared data keys (env vars,
    files, sockets). Needs design work.

## Things NOT worth borrowing (investigated, ruled out)

1. **cwe_checker's IR normalization** — 11 passes for LOW pcode. Almost none apply to HIGH
   pcode (SSA, decompiler-optimized). Only noreturn is relevant (listed above).
2. **cwe_checker's checker registration** — manually maintained `vec![]` same as our
   `CHECKERS` list. `cwe_module!` macro is Rust boilerplate reduction, not architecture.
3. **BinAbsInspector's KSet domain** — forward abstract interpretation, wrong paradigm.
4. **GhiHorn's Horn clause encoding** — reachability, not bounds-check proofs. Same opcode
   mapping as us. CHC/whole-function encoding is overkill. CAST handling not fully sound.
5. **Karonte's taint-based detection** — "is length tainted?" is the entire check. Strictly
   weaker. Guard handling removes taint on ANY comparison (no correctness proof).
6. **BinAbsInspector's low-pcode approach** — high pcode is better (SSA, named calls, no
   register aliasing).
7. **All output/reporting** — we already have SARIF, witnesses, confidence. Everyone else
   is worse.
8. **BinAbsInspector's region typing** — Heap/Local/Global/Reg enum. Not worth adopting
   without forward analysis.
9. **cwe_checker's signed-offset MemRegion** — `BTreeMap<i64>`. Cleaner for negative stack
   offsets but not a correctness gap.
10. **BinAbsInspector's pre-compiled test binaries** — brittle address-pinned assertions.
    Compiling from source is strictly better (we already do this).
11. **Karonte's zero test infrastructure** — nothing to learn from.

---

## Interesting observations

1. **BinAbsInspector uses same Z3 surface as us** (`BitVecExpr`, `Optimize`, `MkMaximize`)
   but for completely different purpose (branch refinement vs overflow proof). Same tool,
   different job.

2. **GhiHorn's pcode-to-Z3 mapping is essentially identical to ours** — confirms our
   encoding is on the right track. Their opcode→expression mapping matches what we do in
   `_z3_compare()` and `_build_condition()`.

3. **cwe_checker's out-param FIXME** — they tried interprocedural size resolution, hit state
   explosion, gave up. We solved it with a simple INDIRECT check. Sometimes the targeted
   approach beats the general one.

4. **Karonte published at IEEE S&P** with single-binary overflow detection that's just "is
   length tainted?" — no capacity, no guard proof. Their value is entirely multi-binary
   linking. Puts in perspective how our single-binary analysis compares to tier-1 venues.

5. **Nobody in the field tests against known CVEs.** Ground truth testing is a universal gap.
   We have access to the MediaTek driver + CVE landscape — could be first to do this
   systematically.

6. **Z3 reachability is feasible** — GhiHorn proves it works on Ghidra pcode. We could use
   it for dead-code filtering (is sink reachable after noreturn?) without the full Horn clause
   machinery — a simple dominator check suffices for the common case.

---

## Repos cloned to ~/tools/ for deeper analysis

- `~/tools/BinAbsInspector/` — Java Ghidra plugin, abstract interpretation + Z3 refinement
  - Key files: `ConstraintSolver.java` (Z3), `KSet.java` (abstract domain),
    `MemoryCorruption.java` (CWE-787), `CheckerManager.java` (checker registration)
- `~/tools/cwe_checker/` — Rust, Ghidra lift to own IR, forward abstract interpretation
  - Key files: `checkers/cwe_119/` (buffer overflow), `abstract_domain/` (memory model),
    `ghidra_pcode/ir_passes/` (normalization), `analysis/pointer_inference/` (dataflow)
- `~/tools/kaiju/` (contains GhiHorn) — Java Ghidra plugin, Horn clause reachability
  - Key files: `hornifer/horn/expression/PcodeExpression.java` (pcode-to-Z3),
    `HornProgram.java` (CFG encoding), `GhiHornFixedPoint.java` (Z3 Fixedpoint)
- `~/tools/karonte/` — Python angr, multi-binary symbolic taint
  - Key files: `tool/bf/bug_finder.py` (overflow detection), `tool/bf/sinks.py` (sink
    handlers), `tool/bbf/border_binaries_finder.py` (multi-binary entry),
    `tool/bdg/` (binary dependency graph)
