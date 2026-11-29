# Roadmap

Prioritized work items: testing gaps, competitive quick wins, detection features, and
strategic direction. Competitive intelligence extracted from prior-art analysis of
BinAbsInspector, GhiHorn, cwe_checker, Karonte, DR. CHECKER, BOIL, and others.

---

## Competitive Position

No direct competitor does sink-anchored backward-slice over Ghidra high-pcode with Z3
bitvector guard proof on stripped binaries. The space is fragmented: Ghidra+Z3 tools
(BinAbsInspector, GhiHorn) solve reachability, not bounds-check proofs; SMT bounds-check
work (CodeQL) targets source code; kernel-driver taint analysis (DR. CHECKER) needs LLVM
bitcode.

### Our advantages (moat)

| Capability | Best competitor alternative |
|---|---|
| 7-tier capacity linking (direct/out-param/field-matched/struct-field-gap/cross-func/caller-walk/stack) | BinAbsInspector: alloc-site only. cwe_checker: gave up on wrappers (FIXME). Karonte: none |
| Z3 guard-vs-capacity arithmetic proof with concrete witness | Nobody proves the guard is wrong |
| Signed-guard wrap detection (signed compare + unsigned copy) | Nobody models this |
| Compound guard handling (AND/OR/NEGATE encoded in Z3) | Nobody reasons about compound guards |
| Unguarded-copy detection (slice intersection + false guard bypass) | cwe_checker: OOB on access, not specifically unguarded copies |
| Out-param via INDIRECT (cwe_checker tried, hit state explosion) | Nobody else has this |
| Field-matched capacity linking (order-independent) | Unique |
| 33 kernel allocators (kmalloc, devm_*, skb, vmalloc families) | Nobody tracks kernel allocators |
| Kernel-specific sinks (copy_from_user, copy_to_user, strscpy) | Nobody tracks these |
| SARIF 2.1.0 output | Nobody else has SARIF |
| Confidence scoring (high/low) | Nobody else has confidence levels |
| False guard bypass (solver signals "no upper bound" to unguarded checker) | Nobody distinguishes protocol checks from real bounds |
| Cross-function capacity via alloc map + 3-frame caller walk with deref-local | Nobody tracks allocations across call boundaries |
| RSP-relative stack local capacity (precise offset matching) | Nobody links stack locals to copy destinations |
| CVE ground-truth testing (12 PASS + 1 partial: CVE-2017-14491/14493, CVE-2020-8597, CVE-2026-53921, CVE-2015-1863, CVE-2020-24490, CVE-2026-36356, CVE-2014-9766, CVE-2026-102805, CVE-2020-12654, CVE-2020-35738, CVE-2026-41445, CVE-2022-27114) | Nobody tests against known CVEs |
| Command injection provenance with Z3 chain liveness (CWE-78) | cwe_checker: backward taint only, no chain validation |
| Standalone CLI on stripped .ko, no Ghidra GUI | BinAbsInspector/GhiHorn: Ghidra plugins only |

### Their advantages (gaps to close)

| Capability | Best competitor | Our gap | Effort | Priority |
|---|---|---|---|---|
| Read-OOB sinks | cwe_checker: memcmp, strncmp, strncasecmp | **CLOSED** (P-1) | Done | Done |
| Multi-CWE coverage | cwe_checker: ~15 CWEs | CWE-787/120/125/78/190 (5 CWEs) | ~2 days per CWE | P-2 **CLOSED** (CWE-190 done) |
| Multi-arch testing | cwe_checker: 12 arch x 2 compilers | 9 arch x 1 compiler | Done | P-3 **CLOSED** |
| Multi-compiler testing | cwe_checker: 2+ compilers | gcc -O2 only | ~1 day per compiler | Medium |
| Multi-binary analysis | Karonte: cross-binary taint via border-binary + BDG | Single binary only | Weeks | Won't close |
| Forward whole-program analysis | BinAbsInspector: checks every LOAD/STORE | Named copy sinks only (misses `buf[i] = x`) | Week+ | Won't close |
| Interprocedural dataflow | cwe_checker: forward+backward fixpoint | 3-frame caller walk + alloc map (partial) | Big | Won't close |
| Loop-based overflow detection | BOIL (research) | Deferred | Week+ | Deferred |

**Parity strategy:** close gaps that reuse existing machinery (same backward-slice +
Z3 engine, new sink specs or CWE rules). Multi-binary and full interprocedural are
different paradigms — competing there means building a different tool. Our moat is
proof depth, not CWE breadth.

**Priority wins:**

- **P-1: Read-OOB sinks — DONE.** `memcmp`/`strncmp`/`strncasecmp`/`bcmp` in
  `SINK_SPECS`. SARIF rule `read-oob` (CWE-125). Also reclassified `write`/`send`/
  `sendto`/`fwrite` from CWE-787 to CWE-125.
- **P-2: CWE-190 integer overflow — DONE.** `IntOverflowChecker` in `pcode/solving/
  int_overflow.py`. Z3 proves multiplication/addition in allocator size args wraps.
  Handles var*const, var+const, var<<const, and both-variable multiplication.
  SARIF rule `integer-overflow-alloc` (CWE-190). CVE-2014-9766 (pixman) PASS,
  CVE-2026-102805 (stb_image_write) PASS. 34 unit tests, 5 e2e cases.
- **P-3: Multi-arch e2e testing — DONE.** 9 architectures: MIPS LE/BE, ARM,
  ARM64, x86-64, i686, PowerPC 32 BE, MIPS64 LE, RISC-V 64 LE. 104 tests ×
  9 arches = 936 parametrizations; 842 pass, 110 skipped. Required fixes to
  chain_liveness, cmd_injection, capacity recovery, and GOT/PLT callee name
  normalization for cross-arch pcode shape differences.

### Key observations from analysis

- GhiHorn's pcode-to-Z3 mapping is essentially identical to ours — confirms encoding is
  correct. Their opcode-to-expression mapping matches `_z3_compare()` / `_build_condition()`.
- BinAbsInspector uses same Z3 surface (`BitVecExpr`, `Optimize`, `MkMaximize`) but for
  branch refinement, not overflow proof. Same tool, different job.
- Karonte published at IEEE S&P with single-binary detection that's just "is length
  tainted?" — no capacity, no guard proof. Value is entirely multi-binary linking.
- Nobody in the field tests against known CVEs. Ground truth testing is a universal gap.

### Reference repos (cloned to ~/tools/)

- `~/tools/BinAbsInspector/` — Java Ghidra plugin, abstract interpretation + Z3 refinement
- `~/tools/cwe_checker/` — Rust, Ghidra lift to own IR, forward abstract interpretation
- `~/tools/kaiju/` (GhiHorn) — Java Ghidra plugin, Horn clause reachability
- `~/tools/karonte/` — Python angr, multi-binary symbolic taint

---

## Phase 1: Critical Test Gaps — DONE

Highest risk — could miss real bugs or report false positives. All 5 gaps closed.

### 1.1 Unguarded-copy verifier path — DONE
- ~~`verifier._z3_result` with `status=="not_applicable"` has no unit test~~
- ~~Witness formatting for unguarded copies untested~~
- 6 tests in `TestUnguardedCopyVerifier`: confirmation routing, full witness format,
  capacity-dependent witness, mixed-list interactions, guard_const irrelevance
- **Files:** `tests/unit/verifier/test_verifier.py`

### 1.2 Product sink multiplier in solver — DONE
- ~~`length_multiplier > 1` path only validated by e2e~~
- 3 tests in `TestProductSinkMultiplier`: capacity division + witness scale-back,
  exact-fit rejection, multiplier=1 unchanged
- **Files:** `tests/unit/solving/test_solver_multiplier.py` (new, split for 400-line limit)

### 1.3 Checker ordering (first-wins) — DONE
- ~~`run_checkers` ordering untested; reorder bug would cause double-reporting~~
- 3 mock-based dispatch tests (`TestCheckerOrdering`): first-wins, fallback, both-empty
- 1 integration test (`TestSolverBeatsUnguarded`): wrong-bound classified correctly
- 1 structural assertion: `CHECKERS[0]` is `SolverGuardChecker`
- **Files:** `tests/unit/pcode/test_pcode_detect.py`

### 1.4 `results_cache.py` — DONE
- ~~`write_results`, `read_manifest`, `read_verified`, `list_results` — zero tests~~
- 16 tests in `test_results_cache.py`: write (file creation, manifest fields,
  binary_path=None, roundtrip, sarif opt-out), read_manifest (valid/missing/corrupt),
  read_verified (valid/missing/corrupt), list_results (empty/sorted/dotfile-skip/no-manifest)
- **Files:** `tests/unit/cli/test_results_cache.py`

### 1.5 `_dedup_sort` — DONE
- ~~Could silently drop valid findings or keep duplicates~~
- 7 tests in `TestDedupSort`: identical deduped, different guard_const/guard_type kept,
  sort by confidence then gap, gap=None before numeric gap, empty input
- **Files:** `tests/unit/pcode/test_pcode_detect.py`

---

## Phase 2: SARIF + Output Improvements — DONE

Quick competitive wins. All 3 items shipped.

### 2.1 Split unguarded-copy into own SARIF rule — DONE
- ~~Both bug classes share `guard-capacity-mismatch` rule ID~~
- New `unguarded-copy` rule ID, routed via `z3.model == "unguarded_copy"`
- **Files:** `src/binprobe/sarif.py`

### 2.2 Add CWE IDs to SARIF output — DONE
- ~~No CWE IDs in SARIF~~
- CWE-787 on wrong-bound rule, CWE-120 on unguarded rule, CWE taxonomy at run level
- **Files:** `src/binprobe/sarif.py`

### 2.3 Dedup logging — DONE
- ~~Silently drop duplicates~~
- Dropped duplicates logged at DEBUG level
- **Files:** `src/binprobe/pcode/detector.py`

---

## Phase 3: Solver Edge Cases — DONE

All 5 categories covered in `tests/unit/solving/test_solver_edges.py` (14 tests).
No production code changes — all tests confirmed existing behavior is correct.

### 3.1 64-bit bitvector tests — DONE
- 3 tests: overflow, signed wrap, tight guard at 64-bit width
- **Files:** `tests/unit/solving/test_solver_edges.py`

### 3.2 Nested compound guards — DONE
- 3 tests: OR-inside-AND (tightens to inner bound), AND-inside-OR (loosens),
  NEGATE-OR-inside-AND (NOT flips OR → lower bound, AND with upper → range)
- **Files:** `tests/unit/solving/test_solver_edges.py`

### 3.3 Multiple compares in same branch — DONE
- 2 tests via full `SolverGuardChecker.check()` pipeline with BOOL_OR fixture:
  two overflows (picks larger gap), one tight + one overflow (overflow still reported)
- **Files:** `tests/unit/solving/test_solver_edges.py`

### 3.4 Bound arithmetic beyond INT_ADD — DONE
- 3 tests: INT_MULT (recovers plausible constant), INT_LEFT (shift amount < GUARD_MIN
  → no recovery → `"no_upper_bound"`), INT_SUB (recovers constant)
- **Files:** `tests/unit/solving/test_solver_edges.py`

### 3.5 Signed exact-fit — DONE
- 3 tests: INT_SLESSEQUAL at capacity (signed wrap → sat), INT_SLESS at cap+1
  (signed wrap → sat), INT_LESSEQUAL at capacity (unsigned tight → None)
- **Files:** `tests/unit/solving/test_solver_edges.py`

---

## Phase 4: E2e Coverage Expansion

False-positive resistance and missing positive patterns.

### 4.1 Missing e2e negatives — DONE
- [x] Correct signed guard (`neg_signed_guard_correct`)
- [x] Correct compound AND guard (`neg_compound_and_both_bound`, session 5)
- [x] Correct `copy_to_user` (`neg_copy_to_user_ok`, session 5)
- [x] `devm_kcalloc` exact fit (`neg_devm_kcalloc_exact`, session 5)
- [x] `strscpy`/`strlcpy` with correct guard (`neg_strscpy_exact`, `neg_strlcpy_ok`, session 5)
- [x] NUL-terminated sinks (`neg_strcpy_no_finding`, `neg_sprintf_no_finding`)
- **Files:** `tests/e2e/cases/negatives/negatives.c`, `sink.h`, `stubs.c`

### 4.2 Stack buffer overflow positive — DONE
- [x] Struct field gap capacity: `struct_field_capacity` infers field size from PTRADD offset
  gaps on the same base param. Confirmed via CVE-2017-14493 (`dhcp6_maybe_relay`, cap 16).
- [x] Stack local capacity via `_stack_local_capacity`: `pos_stack_overflow_cap128` on
  MIPS + ARM. Required fix: sign-extend 32-bit unsigned offsets from `resolve_pointer`
  before comparing against `abs(stack_offset)`. Session 5 drop root-caused and fixed.
- **Files:** `capacity.py` (fix), `guard_basic.c` (e2e), `test_pcode_stack_local.py` (unit)

### 4.3 Missing sink-specific positives — DONE
- [x] `memset` as sole sink (`pos_memset_only_cap32`, session 5)
- [x] `strlcpy`/`strlcat` as sole sink (`pos_strlcpy_cap16`, `pos_strlcat_cap16`, session 5)
- [x] `pread64` (`pos_pread64_cap32`, session 5)
- **Files:** `tests/e2e/cases/sinks/sink_io.c`, `sink_string.c`, `guards/guard_basic.c`

### 4.4 Missing structural patterns — DONE
- [x] Multiple sinks in one function (pos + neg)
- [x] Multiple allocations with different sizes (pos + neg)
- [x] Nested control flow: nested if, switch case (pos + neg)
- 8 new test functions, all 185 e2e tests pass (MIPS + ARM)
- **Files:** `tests/e2e/cases/structural/structural.c`

### 4.5 Multi-compiler e2e — DONE (minimum 2/3 + medium 2/3)
- Infrastructure: `CompilerConfig` dataclass, `BINPROBE_E2E_COMPILERS` env var
  (`label:cc:opt` triples), `build.sh` accepts `OPT` env var, Dockerfile adds clang+lld.
- Optimization levels matter more than compiler brand: gcc -O0 vs -O2 produces bigger
  pcode shape differences than gcc vs clang at same -O2
- Key boundary: CALL-based sinks (memcpy preserved) vs STORE-based (memcpy inlined).
  CVE-2020-24490 broke because gcc -O2 inlined memcpy

**Minimum (3 — covers CALL-vs-STORE boundary + compiler diversity):**
- [x] clang -O2 MIPS — 104/104 pass. Different optimizer, same detection results.
- [ ] gcc -O0 MIPS — **skipped (CONFIG_SKIP_ALL).** Heap capacity recovery breaks: -O0
  suppresses register promotion, so alloc return values go through stack spills that
  sever the SSA def-use chain. All heap allocs fall back to a 4-byte stack local.
  Negatives produce false positives from unrecognized guards. 63 positive failures
  (wrong capacity) + 28 negative failures (false positives). Root cause: the detector's
  capacity linking assumes SSA def-use from alloc to sink; -O0 stack spills break this.
  Fix would require STORE/LOAD pair tracking (memory-based def-use), which is a
  significant engine change.
- [x] gcc -Os MIPS — 104/104 pass. Embedded-typical (OpenWrt), same detection results.

**Medium (add 3):**
- [x] clang -Os MIPS — 104/104 pass. Android/ChromeOS typical.
- [x] gcc -O3 MIPS — 104/104 pass. Aggressive inlining/unrolling.
- [x] gcc -O1 MIPS — redundant: already runs as the default `mipsel` config.

**Maximum (add 2):**
- [ ] clang -Oz — extreme size optimization (iOS/embedded)
- [ ] MSVC (cl.exe) — Windows drivers (.sys). Different ABI, PE loader, calling convention.
  Big effort — separate project phase, not an e2e test variant.

IAR/armcc (bare-metal ARM) — skip. Proprietary, rare in Linux targets. Would need license.

- **Files:** `tests/e2e/build.sh`, `tests/e2e/test_e2e.py`, `tests/docker-compose.e2e.yml`,
  `tests/Dockerfile.e2e`

### 4.6 Multi-arch expansion — DONE (minimum + medium + maximum)
- 9 architectures: MIPS LE 32, ARM LE 32, x86-64, MIPS BE 32, ARM64, i686,
  PowerPC 32 BE, MIPS64 LE, RISC-V 64 LE.
  104 tests × 9 arches = 936 parametrizations; 842 pass, 110 skipped, 0 fail.
- PowerPC 32 BE: 102/104 pass. 2 ARCH_SKIP (stack local capacity + chain
  liveness pcode shape). Required fix: GOT/PLT callee name normalization in
  `model.py` (`00008000.got2.plt_pic32.pread` → `pread`).
- MIPS64 LE: 104/104 pass. Zero issues.
- RISC-V 64 LE: all skipped. Ghidra doesn't resolve function names in RISC-V
  shared libraries (all functions `FUN_ram_*`). Callee names ARE resolved, so
  detection works — but test expectations can't match without function names.
  Remove from ARCH_SKIP_ALL when Ghidra fixes RISC-V .so symbol resolution.
- Prior fixes: chain_liveness varnode-identity + highvar fallback for
  cross-arch buffer matching, offset normalization for x86-64/ARM, negative
  stack offset acceptance for ARM 32-bit, i686 stack-passed parameter
  exclusion from capacity recovery, cmd injection `kind=stack` param
  classification.
- **Files:** `tests/e2e/test_e2e.py`, `tests/Dockerfile.e2e`,
  `tests/docker-compose.e2e.yml`, `src/binprobe/pcode/ir/model.py`,
  `src/binprobe/pcode/solving/cmd_injection.py`,
  `src/binprobe/pcode/analysis/capacity.py`

### 4.7 Cross-arch CVE testing
- CVE binaries are precompiled single-arch. Cross-compiling userspace CVEs
  for MIPS/ARM validates detection on the actual target architectures where
  these bugs are exploited (routers, IoT, embedded).

**Minimum (MIPS LE + ARM + x86-64 for each userspace CVE):**

| CVE | Project | Real targets | Build difficulty |
|-----|---------|-------------|-----------------|
| CVE-2017-14491/93 | dnsmasq | Routers, servers | Easy: `make CC=...` |
| CVE-2020-8597 | pppd | Routers, embedded | Easy: `configure && make` |
| CVE-2015-1863 | wpa_supplicant | Laptops, IoT | Medium: needs TLS config |
| CVE-2026-53921 | odhcpd | OpenWrt routers | Medium: needs libubox/uci |
| CVE-2014-9766 | pixman | Everywhere | Easy: `gcc -shared` |
| CVE-2026-102805 | stb_image_write | Everywhere | Easy: single file |
| CVE-2020-24490 | bluetooth.ko | Kernel | Skip: kernel cross-build |
| CVE-2020-12653/54 | mwifiex.ko | Kernel | Skip: kernel cross-build |
| CVE-2026-36356 | GoAhead | Proprietary | Skip: can't recompile |

---

## Phase 5: Untested Modules + Failure Paths

### 5.1 CLI subcommands — DONE
- 15 tests for `cache_cmd.py` (list/clear/info) in `test_cache_cmd.py`
- 19 tests for `results_cmd.py` (list/show/clear + `_filter_confidence` + `_find_entry`)
  in `test_results_cmd.py`
- Uses `typer.testing.CliRunner` with monkeypatched `CACHE_DIR`/`RESULTS_DIR`
- **Files:** `tests/unit/cli/test_cache_cmd.py`, `tests/unit/cli/test_results_cmd.py`

### 5.2 Failure paths — DONE
- **Production fix:** `_detect_file` now catches `Exception` (not just 4 types) —
  unexpected errors logged at WARNING, known at DEBUG. Prevents single malformed
  function from crashing entire scan.
- 8 tests in `test_pcode_failures.py` (new): empty dir, all-fail, mixed good/bad,
  SliceTooLarge capture, unexpected TypeError capture, WARNING vs DEBUG log levels
- 9 tests in `test_pcode_model.py`: Func.load corrupt JSON + missing file,
  Func.from_dict empty blocks + malformed varnodes/blocks, _entry_block 3-tier
  fallback, compute_dominators empty CFG
- 2 tests in `test_cache.py`: corrupt manifest JSON → cache miss + WARNING log
- **Files:** `detector.py` (fix), `test_pcode_failures.py` (new),
  `test_pcode_model.py`, `test_cache.py`

### 5.3 Underexercised functions ✅ DONE
- `resolve_pointer` — 8 tests: None input, depth cap, INT_SUB, PTRSUB, swapped
  operands, variable index, LOAD/CALL opaque markers
- `_stack_capacity` — 6 tests: array elem*count, largest local, partial array,
  zero/None size, empty locals
- `backward_slice` — 3 tests: MULTIEQUAL follows all inputs, cycle terminates,
  list start_vns
- `shared_varnodes` — 2 tests: intersection, disjoint
- `Confidence` — 7 tests: rank() with enum/string/invalid, at_least() filtering
- **Files:** `tests/unit/pcode/test_pcode_model.py` (+94 lines),
  `tests/unit/pcode/test_pcode_capacity.py` (+26 lines),
  `tests/unit/test_confidence.py` (new, 42 lines).

---

## Phase 6: New Detection Features

Each is 1+ day effort. Ordered by value/effort ratio.

### 6.1 CWE-190 checker (integer overflow) — DONE
- `IntOverflowChecker` in `pcode/solving/int_overflow.py` (399 lines) + `helpers.py` (52).
  Thin wrapper in `pcode/checkers/int_overflow.py`. SARIF rule `integer-overflow-alloc`
  (CWE-190, level `error`).
- Handles var*const, var+const, var<<const (treated as var*2^shift), and both-variable
  multiplication. Z3 `Optimize` proves wrapping; guard checking suppresses safe cases.
  Both-variable findings at medium confidence; single-variable at high.
- 34 unit tests in `test_int_overflow.py` + `test_int_overflow_parts.py`. 5 e2e cases
  in `allocs/int_overflow.c` (3 pos + 2 neg).
- **CVE ground truth:**
  - CVE-2014-9766 (pixman) **PASS** — `_pixman_bits_image_init`: both-variable
    `height * stride` 32-bit wrap, sign-extended to 64-bit for malloc. Guard
    `_pixman_multiply_overflows_size` checks at size_t width (64-bit), ineffective
    against 32-bit int wrap.
  - CVE-2026-102805 (stb_image_write) **PASS** — `stbi_write_png_to_mem`:
    `STBIW_MALLOC((x*n+1) * y)` wraps 32-bit, subsequent memmove overflows.
  - CVE-2015-5297 (pixman) **xfail** — pointer arithmetic wrap in
    `general_composite_rect`, not CWE-190. 32-bit only; x86-64 binary not vulnerable.

### 6.2 Interprocedural backward slice
- Currently backward_slice stops at CALL ops. Guard constants from helper functions
  (`bound = get_max_size()`) are lost when Ghidra doesn't inline them.
- cwe_checker: full interprocedural fixpoint. BinAbsInspector: k-CFA context sensitivity.
  Karonte: depth-limited call following. All heavier than what we need.

**Approach: criteria-based callee walk (not depth-limited).** Follow any CALL return
where callee is: (a) available in pcode cache (already decompiled), (b) small (under
~50-100 ops), (c) has deterministic return (single RETURN or all paths return same
constant), (d) not in visited set (cycle-safe). Chains naturally through
`get_max() → config_read() → CONST` without arbitrary depth cap. Stops organically at
complex functions, indirect calls, and anything not decompiled. Same bounded-walk
pattern as `caller_param_capacity` in `callers.py`. Needs function index or lazy loader
across decomp cache (currently `_detect_file` loads one function at a time).

**Enhancement: symbolic callee return via Z3.** Instead of recovering exact constants,
encode callee's return value as a constrained `BitVec` from its branches/returns, then
compose with caller's guard proof in same Z3 session. Handles non-constant returns
(e.g. `if (type==1) return 64; if (type==2) return 128; return 256;`) — Z3 reasons
over all possible returns via `Optimize.maximize` with symbolic bound. Strictly more
correct than constant recovery. Worth it when real targets have branching bound helpers;
equivalent to plain constant recovery when callees just `return CONST`. Prototype as
enhancement on top of criteria-based walk: same infra, better Z3 reasoning layer.

- Effort: ~2-3 days (criteria walk + symbolic return)

### 6.3 Multi-level pointer resolution — DONE
- `resolve_pointer` follows through one LOAD: resolves the LOAD's address input
  and produces a structural key with `[offset]` suffix (e.g. `"param_1/a0:4[0x10]"`)
- Two LOADs of the same struct field at different instruction addresses now produce
  the same base_key, enabling correct grouping in `struct_field_capacity` and
  `unguarded_stores` capacity recovery
- Internal `_loads_left=1` parameter, default on. Callers that filter by param names
  or stack storage are unaffected. Second LOAD in chain falls back to opaque `LOAD@`.
- 5 unit tests for resolve_pointer + 2 for struct_field_capacity nested gap
- **Files:** `pointers.py` (core), `test_pcode_model.py`, `test_pcode_struct_fields.py`

### 6.4 CWE-789 checker (excessive allocation) — ABANDONED
- Prototyped and reverted (session 13). "Variable size, no bound" fires on most
  `malloc(param)` calls. Without interprocedural taint tracking (is the size
  actually from network input?), the signal is too low for stripped binaries
  where caller-validated sizes look identical to attacker-controlled ones.
  The 6 existing checkers each prove concrete defects; CWE-789 would dilute output.
- Revisit only if interprocedural taint is added (6.11 / different paradigm).

### 6.5 Read-OOB sinks — DONE (P-1)
- `memcmp`, `strncmp`, `strncasecmp`, `bcmp` added to `SINK_SPECS` (length at arg 2)
- New SARIF rule `read-oob` (CWE-125), routed by sink name via `READ_OOB_SINKS` set
- Also reclassifies existing read-from-buffer sinks (`write`, `send`, `sendto`, `fwrite`)
  from CWE-787 to CWE-125 — corrects a misclassification
- 3 e2e positives (memcmp, strncmp, bcmp) + 1 negative (tight guard)
- CVE ground truth: no strong variable-length memcmp CVE found (most real-world cases use
  constant lengths or custom wrappers). U-Boot CVE-2026-74225 is a follow-up candidate.
- **Files:** `sinks.py` (4 entries + `READ_OOB_SINKS`), `sarif.py` (new rule + routing),
  `sink_compare.c` (new), `sink.h`, `stubs.c`, `test_e2e.py`, `test_pcode_allocs.py`,
  `test_cli_sarif.py`

### 6.6 Store-extent checker (parameter-bounded buffer writes) — DONE (V1)
- Detect overflows where constant-sized writes through a function parameter exceed the
  guarantee of a dominating guard on a sibling size parameter.
- Handles both constant-length copy CALLs and raw STORE ops through param pointers.
- Z3 `Optimize.minimize` on the guard condition to find the guaranteed buffer floor.
- **CVE-2026-53921 (odhcpd `build_ia`) confirmed:** guard guarantees 16 bytes, writes
  reach 29. Gap 13 bytes. Flipped from xfail to PASS.
- **Files:** `pcode/solving/store_extent.py` (342 lines), integrated in `detector.py`,
  `verifier.py`, `sarif.py` (new `store-extent-overflow` rule, CWE-787).
- **V1 limitations** (follow-up work):
  - Only handles **param-based destinations** (`buf` is a function parameter). Does NOT
    detect writes through struct-field pointers (`s->buf`) where the guard is on a
    sibling field (`s->buflen`). This blocks CVE-2020-12653 and CVE-2020-12654.
  - Path-sensitive extent (counting only writes on feasible paths) is V2.
  - No path verification via `verify_path` (Z3 SAT already proves feasibility).

### 6.6a Store-extent V2: struct-field destinations
- Extend store-extent checker to detect writes through struct-field pointers where the
  guard is on a sibling struct field, not a sibling function parameter.
- **Motivated by:** CVE-2020-12653 + CVE-2020-12654 (mwifiex). gcc x86-64 inlines
  memcpy into STORE ops. Destinations are struct fields (`vs_param_set->ie`,
  `wmm_tlv->*`). The guard checks a struct field length, not a function parameter.
  V1's param-based buf↔buflen pairing doesn't fire.
- **Approach:** Instead of `resolve_pointer` → param base, trace STORE dests to
  `LOAD@addr` bases (struct field loads). Group by base, compute extent. Find guards
  that reference the same base (or a field at the same struct base + different offset).
- **Hard parts:** struct base identity without type info; distinguishing field guards
  from unrelated comparisons; cross-field offset arithmetic.
- **Status update (session 9):** `--struct-map` and `--gdt` passthrough shipped (session 8).
  `struct_map.py` and `unguarded_stores.py` implemented and integrated. DWARF-rebuilt .ko
  binaries have struct types in struct_map. `check_unguarded_stores` fires for all 3 kernel
  CVEs but capacity recovery is wrong for mwifiex (1 byte instead of real field size).
  CVE-2020-24490 works because `hci_dev` struct_map has clean field boundaries at the
  `last_adv_data` offset. Remaining blocker: struct_map type inference picks wrong structs
  for LOAD-based pointer bases, and struct_field_gap gives minimal gaps in large mixed
  STORE groups.
- **Status update (session 10):** Deep investigation. Three approaches exhausted:
  (1) Varnode type annotations: Ghidra exports `varnodes[].type` but dest pointer is
  `u8 *` (the C source declares `u8 **buffer`, cast happens inside function body).
  (2) DWARF param types: ghidra-decomp 1.5.5 propagates DWARF param types, but DWARF
  says `u8 **` — that's the actual C signature, not the struct pointer.
  (3) DWARF local vars: Ghidra sees `mwifiex_ie_types_vendor_param_set *vs_param_set`
  in DWARF but can't resolve it to a varnode ("Unresolved local var" — optimized out).
  `infer_type` offset matching picks `cfg80211_wowlan_wakeup` (5/5 offset match) over
  `ieee_types_vendor_specific` (1/5) because byte STOREs at [0,1,2,4] look like
  individual fields, not writes within a single 6-byte header.
  **Blocked on:** Ghidra upstream improving local variable resolution, or caller-site
  type propagation (caller passes typed pointer). Neither ghidra-decomp nor Z3 nor
  binprobe can recover the type from current pcode.
- **Status update (session 16):** Wired schema v9 `arg_types` from caller CALL records
  into `_recover_capacity` fallback chain. New `caller_types.py` module: `_parse_struct_type`
  filters primitives, `caller_param_type` resolves struct type from callers when all agree.
  `_base_type_name` fixed with highvar fallback (varnodes keyed by vn id, not highvar name)
  and primitive filtering. **CVE-2020-12654 PASS:** capacity 230 from struct_map
  `mwifiex_private` via DWARF varnode type annotation (highvar fallback was the fix — DWARF
  already typed the varnode, lookup was broken). CVE-2020-12653 still blocked: gcc inlines
  `mwifiex_cmd_append_vsie_tlv` via tail call (JMP), no CALL boundary exists in pcode.
  `arg_types` wiring still valuable for stripped binaries without DWARF.
  17 new unit tests (8 `_parse_struct_type` + 7 `caller_param_type` + 2 integration).
- Effort: ~2-3 days binprobe side + ghidra-decomp GDT builder

### 6.7a Stack memory SSA (STORE/LOAD pair tracking)
- At -O0, gcc spills all locals to stack. `malloc` return → STORE to stack slot →
  LOAD from stack slot → memcpy dest. No SSA edge across the memory round-trip.
  `backward_slice` stops at the LOAD, capacity recovery fails (falls back to 4-byte
  stack local), guard linking fails (guards also go through spills).
- **Approach:** Build a lazy stack-store index mapping stack offsets to STORE ops.
  When `backward_slice` hits a LOAD from a stack offset, follow through the matching
  STORE's value operand. Heuristic for multiple STOREs: pick highest seq before the
  LOAD (overapproximation, safe — false links filtered by Z3 or fail capacity match).
- Unblocks `mipsel-O0` in e2e (currently CONFIG_SKIP_ALL). Capacity recovery and
  guard linking need zero changes — they already use backward_slice.
- ~160 lines across 3 files. No circular imports (lazy index builder in dataflow.py).
- Effort: ~2 days

### 6.7 General forward indexing analysis
- BinAbsInspector checks every LOAD/STORE in function; we only check named copy sinks
- Misses `buf[i] = x` indexing overflows with variable index
- Would require forward analysis pass — significant architecture shift
- 6.6 (store-extent) covers the constant-offset subset; this covers variable-index
- Effort: ~1 week

### 6.8 Loop sinks
- `STORE` under CFG back-edge. `loop_header` and `back_edges` already in pcode schema
- BOIL paper argues that treating library calls as sinks misses loop-based copies
- Needs confirmed positive case first. Most copy loops have variable bounds (nothing to flag)
- Effort: ~1 week

### 6.9 CWE-78 checker (command injection) — DONE
- Backward-slices command arg of `system`/`popen`/`execve` etc., reports non-constant origins.
- `CMD_SINKS`: system, popen, execve, execvp, execl, execlp, dlopen, wordexp.
- Origin classification: param, call_return, load, fmt_call. Stack buffer fallback traces
  through sprintf/snprintf args.
- Z3 chain liveness validation (`chain_liveness.py`): verifies tainted data survives from
  buffer writer to command sink. Pure QF_BV offset-range constraints. UNSAT = chain dead,
  finding dropped. Always-on (not behind a flag).
- SARIF rule `cmd-injection-provenance` (CWE-78, level `note`).
- CVE-2026-36356 (MeiG GoAhead router) confirmed: `system() ← sprintf@00014338`.
- **Files:** `solving/cmd_injection.py`, `solving/chain_liveness.py`,
  `checkers/cmd_injection.py`, `sarif.py`, `verifier.py`, `cli/scan.py`,
  `sink_cmd.c` (e2e), `test_cmd_injection.py`, `test_chain_liveness.py`

### 6.10 CVE ground truth testing — IN PROGRESS
- Nobody in the field tests against known CVEs — first to do it systematically
- Strongest possible validation: does binprobe find real bugs in real binaries?
- Decomp once (slow), cache pcode, run detection repeatedly (fast, seconds)
- Custom e2e fixtures test engine mechanics; CVE rediscovery tests real-world effectiveness
- **Status:** 15 CVEs integrated, 12 PASS + 1 partial (5 overflow + 1 store-extent + 1 cmd injection + 5 int overflow + 1 unguarded-store) + 1 xfail + 1 skipped. SHA-256 hash verification on all binaries. Runs under `make e2e`.
  - CVE-2017-14491 **PASS** — unguarded memcpy in `add_resource_record`, capacity 1535 via
    3-frame caller walk + alloc map + deref-local + false guard bypass.
  - CVE-2017-14493 **PASS** — unguarded memcpy in `dhcp6_maybe_relay`, capacity 16 via
    struct field gap + solver false guard fix.
  - CVE-2020-8597 **PARTIAL** — pppd `eap_response` signed guard mismatch PASS (INT_SLESS
    bound 0x10 < capacity 0x100), `eap_request` unguarded copy xfail (tautological guard
    not recognized after Ghidra pcode shape change). Stack local capacity via RSP-relative
    offset matching.
  - CVE-2026-53921 **PASS** — store-extent overflow in `build_ia`, guard guarantees 16,
    writes reach 29, gap 13.
  - CVE-2015-1863 **PASS** — unguarded memcpy in `p2p_add_device`, capacity 36 via
    struct field gap 884..920 on CALL return base through phi node. Required
    struct_field_capacity x86-64 fix (resolve_pointer rewrite).
  - CVE-2020-12653 **skipped** — gcc x86-64 inlines memcpy, store-extent V1 handles param
    dests only (needs struct-field dest support, 6.6a). Scan skipped to save ~15s.
  - CVE-2020-12654 **skipped** — same blocker. Re-enable when 6.6a ships.
  - CVE-2020-24490 **PASS** — BleedingTooth. gcc x86-64 inlines memcpy and
    `store_pending_adv_report` into `process_adv_report` (zero CALL sinks).
    `check_unguarded_stores` detects STORE group on `hdev/RDI:8` base (37 stores,
    offsets 2718-2767). Capacity 31 from struct_map `hci_dev` field lookup. Session 9.
- Effort: ~1 day infrastructure (done) + ongoing per-CVE work

**Candidate CVEs (13 total, source-verified against upstream patches).**

Expected outcomes: 3 expected miss (CVE-2022-37434: unsigned underflow in length
ternary, multi-call state machine; CVE-2022-25315: integer overflow in size calc;
CVE-2023-0179: arithmetic sign error). 1 parked (U-Boot DHCPv6: blocked on
capacity recovery + comparison dual-buffer). 3 new int-overflow candidates
(CVE-2026-41445 KissFFT, CVE-2020-35738 WavPack, CVE-2022-27114 HTMLDoc) —
all userspace, easy builds, direct malloc calls.

Build approach: checkout vulnerable version, compile module/binary, decomp with Ghidra,
cache pcode, pin expected findings. Detection runs without Ghidra on cached pcode.
Not every-commit — release gate / weekly.

---

#### CVE-1: CVE-2020-12653 — mwifiex vendor-specific IE overflow (unguarded)

- **File:** `drivers/net/wireless/marvell/mwifiex/scan.c`
- **Function:** `mwifiex_cmd_append_vsie_tlv()`
- **Sink:**
  ```c
  memcpy(vs_param_set->ie, priv->vs_ie[id].ie,
         le16_to_cpu(vs_param_set->header.len));
  ```
- **Bug:** copy length from firmware header field, never checked against
  `MWIFIEX_MAX_VSIE_LEN`. Destination is fixed-size array in struct.
- **Fix:** `b70261a288ea4d2f4ac7cd04be08a9f0f2de4f4d` — adds
  `if (le16_to_cpu(...) > MWIFIEX_MAX_VSIE_LEN) break;` before the memcpy.
- **Affected:** kernel up to ~5.6.
- **Build:** `CONFIG_MWIFIEX=m CONFIG_MWIFIEX_SDIO=m`, then
  `make M=drivers/net/wireless/marvell/mwifiex modules`.
  Checkout: `git checkout b70261a288ea^`.
- **Detection:** skipped. gcc x86-64 inlines `mwifiex_cmd_append_vsie_tlv` via tail call
  (JMP), merging its code into the caller. No CALL boundary exists in pcode, so neither
  caller-site `arg_types` nor varnode type annotation can help — the function's code is
  merged into the caller's pcode. Would need write-extent disambiguation or separate
  handling of tail-call-inlined functions.
- **Source:** <https://github.com/torvalds/linux/commit/b70261a288ea4d2f4ac7cd04be08a9f0f2de4f4d>

#### CVE-2: CVE-2020-12654 — mwifiex WMM element overflow (unguarded)

- **File:** `drivers/net/wireless/marvell/mwifiex/wmm.c`
- **Function:** `mwifiex_ret_wmm_get_status()`
- **Sink:** unchecked `memcpy` of WMM element, sized from element's own length byte + 2,
  into fixed-size WMM structure.
- **Bug:** element length from remote AP, nothing checks it against destination struct size.
- **Fix:** `3a9b153c5591548612c3955c9600a98150c81875` — adds length check before memcpy.
- **Affected:** same as CVE-1, same module.
- **Build:** same as CVE-1 (same directory).
  Checkout: `git checkout 3a9b153c5591^`.
- **Detection:** PASS. gcc inlines memcpy. `check_unguarded_stores` fires on 19-store
  group spanning 498-1733 on `priv/RDI` base. Capacity 230 from struct_map
  `mwifiex_private` field lookup (gap 498..728). Fixed in session 16: `_base_type_name`
  highvar fallback (varnodes keyed by vn id, not highvar name) + primitive filtering
  (`u8 *` → None). DWARF already typed the varnode as `mwifiex_private *`, the lookup
  was just broken.
- **Source:** <https://github.com/torvalds/linux/commit/3a9b153c5591548612c3955c9600a98150c81875>

#### CVE-3: CVE-2020-24490 — Bluetooth BleedingTooth advertising overflow (unguarded)

- **File:** `net/bluetooth/hci_event.c`
- **Functions:** `store_pending_adv_report()`, `process_adv_report()`,
  `hci_le_ext_adv_report_evt()`
- **Sink:** copy of advertising data into `last_adv_data` buffer (31 bytes,
  `HCI_MAX_AD_LENGTH`). Extended advertising reports can carry up to 255 bytes.
- **Bug:** nothing limits length to 31 before copy. Google writeup says overflow reaches
  offset 0xbaf.
- **Fix:** `a2ec905d1e160a33b2e210e45ad30445ef26ce0e` — adds
  `if (len > HCI_MAX_AD_LENGTH) return;` in `store_pending_adv_report()` and gates
  legacy-only paths on `!ext_adv`.
- **Affected:** introduced by c215e93 (extended ADV report processing), ~4.19/5.x, up to
  2020-07 fix. Stable backports exist including 4.4.
- **Build:** `CONFIG_BT=m`, then `make M=net/bluetooth modules`.
  Checkout: `git checkout a2ec905d1e16^`.
- **Detection:** PASS. gcc x86-64 inlines memcpy and `store_pending_adv_report` into
  `process_adv_report` — zero CALL ops. `check_unguarded_stores` detects STORE group
  on `hdev/RDI:8` base (37 stores, offsets 2718-2767). Capacity 31 from struct_map
  `hci_dev` field lookup (matches `HCI_MAX_AD_LENGTH` exactly). Session 9 fix: added
  `check_unguarded_stores` to no-sinks early return path in `detect_in_func`.
- **Sources:**
  <https://github.com/torvalds/linux/commit/a2ec905d1e160a33b2e210e45ad30445ef26ce0e>,
  <https://google.github.io/security-research/pocs/linux/bleedingtooth/writeup.html>

#### CVE-4: CVE-2017-14491 — dnsmasq DNS reply heap overflow (unguarded)

- **File:** `src/rfc1035.c`
- **Function:** `add_resource_record()`
- **Sink:** inside `switch(*format)` block, case `'t'`:
  ```c
  case 't':
      usval = va_arg(ap, int);
      sval = va_arg(ap, char *);
      if (usval != 0)
          memcpy(p, sval, usval);
      p += usval;
      break;
  ```
- **Bug:** `usval` is caller-supplied length used to build DNS reply record for
  attacker-controlled domain name. Zero bounds check against remaining reply buffer space
  (`limit`). Every other case in the same switch was equally unguarded pre-patch.
- **Fix:** `0549c73b7ea6b22a3c49beb4d432f185a81efcbc` (v2.78) — introduces
  `CHECK_LIMIT(size)` macro, calls it before every write in `add_resource_record`.
- **Affected:** dnsmasq before 2.78 (standard DNS/DHCP forwarder on nearly every consumer
  router — OpenWrt, DD-WRT, etc.).
- **Build:** `git clone https://github.com/imp/dnsmasq.git && git checkout v2.77 && make`.
  Single binary, no deps beyond libc. Compiles in seconds.
- **Detection:** unguarded copy. Length from caller, no dominating branch constrains it.
  Destination is heap buffer.
- **Sources:**
  Google Project Zero advisory,
  <https://access.redhat.com/security/cve/CVE-2017-14491>

#### CVE-5: CVE-2017-14493 — dnsmasq DHCPv6 stack overflow (unguarded)

- **File:** `src/rfc3315.c`
- **Function:** `dhcp6_maybe_relay()` — RFC 6939 client-link-layer-address option handling.
- **Sink:**
  ```c
  if ((opt = opt6_find(opts, end, OPTION6_CLIENT_MAC, 3))) {
      state->mac_type = opt6_uint(opt, 0, 2);
      state->mac_len = opt6_len(opt) - 2;
      memcpy(&state->mac[0], opt6_ptr(opt, 2), state->mac_len);  // no check
  }
  ```
- **Bug:** `state->mac` is `unsigned char mac[DHCP_CHADDR_MAX]` (16 bytes) on the stack
  (`struct state` is stack-local). `state->mac_len` comes from attacker-controlled DHCPv6
  option length field (`opt6_len(opt) - 2`, up to ~65533). No branch constrains it.
- **Fix:** `3d4ff1ba8419546490b464418223132529514033` (v2.78) — adds:
  ```c
  if (opt6_len(opt) - 2 > DHCP_CHADDR_MAX) return 0;
  ```
- **Affected:** dnsmasq before 2.78.
- **Build:** same as CVE-4 — `git checkout v2.77 && make`.
- **Detection:** PASS. Capacity 16 from struct field gap (PTRADD offsets 152..168).
  Unguarded copy confirmed after solver false guard fix (no-bound-const / sub-capacity
  guard constants treated as non-constraining). Medium confidence.
- **Source:** <https://access.redhat.com/security/cve/CVE-2017-14493>

#### CVE-6: CVE-2026-53921 — odhcpd DHCPv6 wrong-bound guard (GOLDEN CASE)

- **File:** `src/dhcpv6-ia.c`
- **Function:** `build_ia()`
- **Sink:**
  ```c
  static size_t build_ia(uint8_t *buf, size_t buflen, uint16_t status, ...) {
      size_t ia_len = sizeof(o_ia);
      if (buflen < ia_len)        // the ONLY guard
          return 0;
      if (status) {
          struct _o_packed { uint16_t type, len, val; } o_status = { ... };
          memcpy(buf + ia_len, &o_status, sizeof(o_status));  // writes ia_len..ia_len+6
          ia_len += sizeof(o_status);
      }
  ```
- **Bug:** guard checks `buflen < ia_len` (4 bytes = `sizeof(o_ia)`) but memcpy writes
  `ia_len + sizeof(o_status)` (4 + 6 = 10 bytes). Guard compares against wrong constant —
  missing `sizeof(o_status)`. `buf` is caller's `uint8_t pdbuf[512]` stack array in
  `dhcpv6.c`. Repeated calls via crafted DHCPv6 REQUEST with enough IA options push past
  the 512-byte stack buffer.
- **Fix:** `d329a15413387027453644cd363dca06ade28328`:
  ```c
  + if (buflen < ia_len + sizeof(o_status))
  +     return 0;
    memcpy(buf + ia_len, &o_status, sizeof(o_status));
  ```
  Exactly the "wrong constant corrected" shape.
- **Affected:** odhcpd (OpenWrt's DHCPv4/DHCPv6/RA daemon) before 24.10.8 / 25.12.5.
  CVSS 9.8. Disclosed ~June-July 2026.
- **Build:** `git clone https://github.com/openwrt/odhcpd.git`,
  `git checkout d329a154~1`, `cmake -B build && cmake --build build`.
  Needs `libubox` and `uci` dev headers (from OpenWrt package feeds or buildable standalone
  from `github.com/openwrt/libubox` and `github.com/openwrt/uci`).
- **Detection:** wrong-bound guard, but gcc `-Os`/`-O1` inlines the 6-byte `o_status`
  memcpy into direct stores — no copy sink to anchor on. At `-O0` the memcpy call is
  preserved and the existing engine catches it. Test fixture uses `-O0`; production
  detection of this pattern requires Phase 6.6 (store-extent checker). Guard is
  `buflen < 0x10` (16), writes reach 0x16 (22), gap 6 bytes. Companion CVE-2026-53922
  (size_t underflow in `dhcpv6_ia_handle_IAs`, same commit) is worth a second case
  from the same binary.
- **Source:** <https://github.com/openwrt/odhcpd/commit/d329a15413387027453644cd363dca06ade28328>

#### CVE-6b: CVE-2020-8597 — pppd EAP stack overflow (tautological guard + signed mismatch)

- **File:** `pppd/eap.c`
- **Functions:** `eap_request()`, `eap_response()`
- **Sink:** `BCOPY(inp, rhostname, vallen - sizeof(rhostname))` — copies EAP peer name
  into stack buffer `rhostname[256]`.
- **Bug (eap_request):** guard `vallen >= len + sizeof(rhostname)` is always false given
  prior `vallen < len` check. The guard is tautologically dead. No effective upper bound
  on copy length.
- **Bug (eap_response):** signed guard `INT_SLESS` bound 0x10 < capacity 0x100. Negative
  length values pass the signed comparison but wrap to huge unsigned copy.
- **Fix:** `8d7970b8f3db727fe798b65f3377fe6787575426` — adds proper length check.
- **Affected:** ppp 2.4.2 through 2.4.8. CVSS 9.8.
- **Build:** `git clone https://github.com/paulusmack/ppp.git && git checkout ppp-2.4.8 &&
  ./configure && make`. Single binary, standard deps.
- **Detection:** PASS. `eap_request` detected as unguarded copy (tautological guard
  bypassed). `eap_response` detected as guard mismatch (signed guard wrap). Stack local
  capacity 256 recovered via RSP-relative `_stack_local_capacity`.
- **Source:** <https://github.com/paulusmack/ppp/commit/8d7970b8f3db727fe798b65f3377fe6787575426>

#### CVE-7: CVE-2015-1863 — wpa_supplicant P2P SSID heap overflow (unguarded)

- **File:** `src/p2p/p2p.c`
- **Function:** `p2p_add_device()`
- **Sink:**
  ```c
  if (msg.ssid &&
      (msg.ssid[1] != P2P_WILDCARD_SSID_LEN ||
       os_memcmp(msg.ssid + 2, P2P_WILDCARD_SSID, P2P_WILDCARD_SSID_LEN) != 0)) {
      os_memcpy(dev->oper_ssid, msg.ssid + 2, msg.ssid[1]);  // no length check
      dev->oper_ssid_len = msg.ssid[1];
  }
  ```
- **Bug:** `os_memcpy` wraps `memcpy`. `dev->oper_ssid` is `u8 oper_ssid[32]` in
  heap-allocated `struct p2p_device`. `msg.ssid[1]` is SSID IE 8-bit length byte from
  attacker-sent Probe Response / P2P Public Action frame (0-255). Existing condition checks
  SSID *content* (wildcard match), never length. Zero dominating branch bounds the length.
- **Fix:** `9ed4eee345f85e3025c33c6e20aa25696e341ccd`:
  ```c
  + msg.ssid[1] <= sizeof(dev->oper_ssid) &&
  ```
  Added to the existing if-condition. 1-line fix.
- **Affected:** wpa_supplicant v1.0-v2.4 with `CONFIG_P2P=y`. Also in hostapd (shared
  `src/p2p/`).
- **Build:** `git clone https://w1.fi/hostap.git && cd hostap/wpa_supplicant &&
  git checkout hostap_2_4 && cp defconfig .config && echo CONFIG_P2P=y >> .config && make`.
  Built with `CONFIG_TLS=internal CONFIG_DRIVER_NONE=y` to avoid libssl/libnl deps.
  `os_memcpy` is a macro expanding to `memcpy` in default build — sink fires on `memcpy`.
- **Detection:** PASS. Unguarded copy confirmed. Capacity 36 via struct field gap
  884..920 (medium confidence). Dest `dev->oper_ssid` at offset 884 in heap-allocated
  `struct p2p_device`, base pointer from CALL return through phi node. Required
  struct_field_capacity rewrite to use `resolve_pointer` (handles INT_ADD, CALL bases,
  phi nodes). Different attack surface (802.11 management frames vs DNS/DHCP). Heap
  overflow into adjacent struct fields.
- **Sources:**
  <https://w1.fi/security/2015-1/>,
  upstream commit `9ed4eee345f8`

#### CVE-8: CVE-2022-37434 — zlib inflate extra-field overflow (expect miss)

- **File:** `inflate.c`
- **Sink:** `zmemcpy` (macro for `memcpy`) in inflate extra-field handling.
- **Bug:** NOT a simple wrong-bound. The zmemcpy length is a ternary
  `len + copy > extra_max ? extra_max - len : copy`. When `len >= extra_max` (after
  multiple `inflate()` calls), `extra_max - len` underflows unsigned to ~4GB. Fix adds
  `len < extra_max` guard before the zmemcpy (commit `eff308af425b`).
- **Why it's hard:** (1) length is an unsigned underflow in a ternary, not a missing/wrong
  bound constant; (2) capacity (`extra_max`) set by caller via `inflateGetHeader()` in a
  prior API call — multi-call state machine, not in-function; (3) overflow only on Nth
  `inflate()` call when cumulative bytes exceed buffer.
- **Fix:** zlib 1.2.13 (commit `eff308af425b67093bab25f80f1ae950166bece1`).
- **Build:** `git clone https://github.com/madler/zlib.git && git checkout v1.2.12 &&
  ./configure && make`. Tiny library, compiles in seconds.
- **Detection:** reclassified as expected miss. Needs integer underflow-in-length detection
  or CWE-190 checker (Phase 6.1). Not a quick win.

#### CVE-9: CVE-2022-25315 — libexpat integer overflow (stress test, expect miss)

- **File:** `lib/xmlparse.c`
- **Function:** `storeRawNames()`
- **Bug:** integer overflow in `rawNameLen` computation leads to undersized reallocation,
  then existing `memcpy` overflows the too-small buffer.
- **Fix:** `eb0362808b4f9f1e2345a0cf203b8cc196d776d9` — adds guard against exceeding
  `INT_MAX - nameLen`. Does not apply when built with `XML_UNICODE`.
- **Build:** `git clone https://github.com/libexpat/libexpat.git &&
  cd libexpat/expat && git checkout R_2_4_4 && ./buildconf.sh && ./configure && make`.
- **Detection:** needs CWE-190 (integer overflow) checker — Phase 6.1. The overflow is in
  the size calculation, not at the copy site. Binprobe currently won't flag this because the
  guard arithmetic looks correct until the integer wraps. A miss here validates the need for
  the CWE-190 feature.
- **Source:** <https://bugzilla.redhat.com/show_bug.cgi?id=2056363>

#### CVE-10: CVE-2023-0179 — netfilter arithmetic sign error (stress test, expect miss)

- **File:** `net/netfilter/nft_payload.c`
- **Function:** `nft_payload_copy_vlan()`
- **Sink:** `memcpy(dst_u8, vlanh + offset - vlan_hlen, ethlen)`
- **Bug:** arithmetic sign error:
  `ethlen -= offset + len - VLAN_ETH_HLEN + vlan_hlen;` should be
  `ethlen -= offset + len - VLAN_ETH_HLEN - vlan_hlen;`
  (`+` vs `-`). The computed `ethlen` wraps rather than being compared to a wrong constant.
- **Fix:** `696e1a48b1a1b01edad542a1ef293665864a4dd0` — 1-line change. Introduced by
  `f6ae9f120dad` (C-VLAN support).
- **Build:** `CONFIG_NF_TABLES=m`, then `make M=net/netfilter modules`.
  Checkout: `git checkout 696e1a48b1a1^`.
- **Detection:** neither wrong-bound nor unguarded cleanly. Z3 wrong-bound strategy looks
  at compare operands; here the length is computed data, not a guarded variable. Destination
  is stack buffer but length is derived. A miss tells us whether we need
  integer-underflow-in-length detection.
- **Source:** <https://github.com/torvalds/linux/commit/696e1a48b1a1b01edad542a1ef293665864a4dd0>

#### CVE-11: CVE-2026-41445 — KissFFT integer overflow in allocation size

- **File:** `kiss_fftndr.c`
- **Function:** `kiss_fftndr_alloc()`
- **Sink:** `KISS_FFT_MALLOC(memneeded)` where `memneeded` includes
  `dimOther*(dimReal+2)*sizeof(kiss_fft_scalar)`, computed in 32-bit `int`.
- **Bug:** both-variable multiplication wraps 32-bit int before widening to `size_t`,
  producing an undersized malloc. Same pattern as CVE-2014-9766 (pixman).
- **Fix:** `8a8e66e33d692bad1376fe7904d87d767730537f` — casts operands to `size_t`,
  adds overflow check.
- **Build:** trivial. Tiny C library, Makefile, zero deps.
  `git clone https://github.com/mborgerding/kissfft.git && git checkout 8a8e66e^`.
- **Detection:** PASS (32-bit binary). `_trace_arith` follows through both-variable
  `INT_ADD` operands to find the wrapping `INT_MULT` underneath. Z3 witness:
  `3221225472 * 4 = 0 (mod 2^32)`. 4 other int-overflow findings also confirmed.
- **Source:** <https://github.com/mborgerding/kissfft/commit/8a8e66e33d692bad1376fe7904d87d767730537f>

#### CVE-12: CVE-2020-35738 — WavPack integer overflow in sample buffer allocation

- **File:** `src/pack_utils.c`
- **Function:** `WavpackPackInit()`
- **Sink:** `malloc(wpc->max_samples * (flags & MONO_FLAG ? 4 : 8))` where
  `max_samples = block_samples + (block_samples >> 1)`.
- **Bug:** var*const multiplication wraps, producing undersized buffer. Subsequent
  `WavpackPackSamples` overflows it.
- **Fix:** `89df160596132e3bd666322e1c20b2ebd4b92cd0` — casts to `int64_t`, bounds
  `num_chans`.
- **Build:** easy. Autotools or CMake, zero required deps.
  `git clone https://github.com/dbry/WavPack.git && git checkout 89df160^`.
- **Detection:** PASS. int-overflow checker, var*const pattern. Ghidra names the function
  `pack_init` (inlined from `WavpackPackInit`). `malloc` wraps 32-bit, confirmed by Z3.
- **Source:** <https://github.com/dbry/WavPack/commit/89df160596132e3bd666322e1c20b2ebd4b92cd0>

#### CVE-13: CVE-2022-27114 — HTMLDoc integer overflow in image allocation

- **File:** `htmldoc/image.cxx`
- **Function:** `image_load_jpeg()`, `image_load_png()`
- **Sink:** `malloc((size_t)(img->width * img->height * img->depth))` — 32-bit int
  product of three terms widened to `size_t`.
- **Bug:** `width*height*depth` wraps 32-bit, undersized malloc, subsequent write
  overflows. Sister bug in PNG loader uses `calloc`.
- **Fix:** `31f780487e5ddc426888638786cdc47631687275` — adds `IMAGE_MAX_DIM` (37837)
  dimension checks to BMP/GIF/JPEG/PNG loaders.
- **Build:** easy. Autotools, needs libjpeg + libpng + zlib.
  `git clone https://github.com/michaelrsweet/htmldoc.git && git checkout v1.9.16`.
- **Detection:** PASS (both JPEG and PNG loaders). Three-term `width * height * depth`
  product. gcc preserves 32-bit int multiplication in x86-64 pcode. `image_load_jpeg`
  at medium confidence (both-variable), `image_load_png` at high confidence.
- **Source:** <https://github.com/michaelrsweet/htmldoc/commit/31f780487e5ddc426888638786cdc47631687275>

### 6.11 Multi-binary linking
- Karonte's border-binary concept: identify binaries that parse external input via string
  cross-refs + DBSCAN clustering, link parent/child binaries through shared data keys
  (env vars, files, sockets, IPC)
- Karonte's single-binary analysis is strictly weaker; value is entirely in cross-binary
  taint propagation. Their architectural concept is the right starting point.
- Heavy design work needed
- Effort: weeks

---

## Phase 7: Sink + Allocator Expansion — DONE

### 7.1 Add `xmalloc` allocator — DONE
- `ALLOC_SPECS` entry `{"size": 0}`, used by userspace projects (binutils, git)
- Unit test + e2e case (`pos_xmalloc_cap64`)
- **Files:** `allocs.py`, `test_pcode_allocs.py`, `alloc_variants.c`, `stubs.c`, `sink.h`

### 7.2 Add `realpath` and `getwd` sinks — DONE
- `SINK_SPECS` entries (both `None`), `SINK_DEST["realpath"] = 1`
- NUL-terminated, no length arg — recognized but skipped by `find_sinks()`
- Unit tests confirm dict entries
- **Files:** `sinks.py`, `test_pcode_allocs.py`

### 7.3 Add `gets` / `gets_s` sinks — DONE
- `gets`: `None` (inherently unsafe, no length arg). `gets_s`: length at arg 1
- Unit tests for both; e2e case for `gets_s` (`pos_gets_s_cap32`)
- **Files:** `sinks.py`, `test_pcode_allocs.py`, `sink_io.c`, `stubs.c`, `sink.h`

---

## Open / Blocked Items

Carried forward from sessions 2–3. Priority order.

### O-1 odhcpd CVE-2026-53921 (golden case) — DONE
- Was blocked on Phase 6.6 (store-extent checker). Store-extent V1 shipped in session 5.
- CVE-2026-53921 flipped from xfail to **PASS**: guard guarantees 16 bytes, writes reach
  29, gap 13. New SARIF rule `store-extent-overflow` (CWE-787).
- Bonus findings confirmed: `handle_client_request` wrong-bound gap 128 bytes,
  `config_parse_interface` unguarded, `send_reconf` unguarded.

### O-2 Cross-func field offset 0 — DONE
- Tier 2c (alloc_map) no longer blanket-skips offset 0. When the dest varnode carries
  a struct type annotation (from ghidra-decomp schema v8+) that matches an alloc_map
  entry's `base_type`, the entry is used. No type info = still skipped (backward compat).
- `_base_type_from_key` in `capacity.py` extracts the struct name from the varnode's
  `type` field via the base_key's storage description.
- Requires ghidra-decomp >=1.5.4 (DWARF param type propagation) for DWARF binaries;
  schema v9 (ghidra-decomp >=1.5.6) adds caller-site arg_types (not consumed yet).
- 6 unit tests in `test_pcode_capacity_offset0.py`.
- **Files:** `capacity.py`, `model.py` (schema v9 acceptance)

### O-3 ARM lower_bound_guard pcode shape — DONE
- Was `pos_lower_bound_guard_cap8` ARCH_SKIP on ARM. Removed from `_ARCH_SKIP_MAP`
  during cross-arch expansion (sessions 12-13). Test function still exists in
  `guard_basic.c:73`, auto-discovered via `E2E_CASE`, passes on all 9 arches
  including ARM. No residual issue.

### O-4 Solver optimization: remove GUARD_MIN — DONE
- Removed `GUARD_MIN` floor (was 16) from `plausible_guard`. Now `0 < g ≤ GUARD_MAX`.
  Z3 handles small constants naturally: tight guards produce unsat, sub-capacity
  guards hit the `bound_val < capacity` early return in `check_guard_overflow`.
- `unguarded_stores.py` keeps its own local `_GUARD_MIN = 16` for gcc size-dispatch
  filtering (different purpose — STORE group patterns, not solver guard evaluation).
- **Files:** `bounds.py`, `test_solver.py`

### O-5 Solver optimization: deeper constant folding — DONE
- `_bound_operand_const` walked one level of arithmetic. Missed multi-step offset
  arithmetic like `INT_ADD(INT_ADD(base, 0x100), 0x200)` where the bound is 0x300.
- Fix: recursive walk through full SSA def-chain via `_fold_const` in new `bounds.py`.
  Accumulates through ADD/SUB/MULT/LEFT/RIGHT, passes through COPY/CAST/ZEXT/SEXT.
  Stops at non-foldable ops (LOAD, STORE, CALL, PTRADD, PTRSUB, params, phi). No depth
  limit — SSA DAG guarantees termination, `visited` set prevents cycles.
- **Files:** `src/binprobe/pcode/solving/bounds.py` (new, 97 lines),
  `solver.py` (362, extracted constants + plausible_guard + bound_operand_const),
  `tests/unit/solving/test_solver_folding.py` (new, 7 tests)

### O-6 Solver optimization: cache cond_expr per branch — NOT VALID
- Investigated session 10. `len_idx_map` grows each iteration — later calls encode
  more length operands than earlier ones. The Z3 expression is legitimately different
  each call. Caching per `(cond_vn, sink_on_true)` would use a stale expression.
  A cache keyed on the full map state has a unique key per call, defeating the purpose.
- Removed from actionable items.

---

## Session Log

### Session 16 — arg_types wiring, MULT-under-ADD fix, 4 new CVEs

**Completed:**
- **Schema v9 `arg_types` wired into unguarded-stores capacity recovery.** New
  `caller_types.py` module (110 lines) extracted from `callers.py` (400-line limit).
  `caller_param_type(func, dest_vn, caller_ctx)` reads `arg_types` from caller CALL
  records, returns struct name when all callers agree. `_base_type_name` fixed with
  highvar fallback + `_parse_struct_type` primitive filtering.
- **CVE-2020-12654 (mwifiex WMM overflow) PASS.** Capacity 230 from struct_map
  `mwifiex_private` via DWARF varnode type (highvar fallback fix).
- **MULT-under-ADD trace in int-overflow checker.** `_trace_arith` follows through
  both-variable `INT_ADD` operands to find wrapping `INT_MULT`/`INT_LEFT` underneath.
  Fixes detection of `malloc(a + b*c)` patterns. ~5 lines changed in `int_overflow.py`.
- **CVE-2020-35738 (WavPack) PASS.** `pack_init`: var*const int overflow in malloc.
- **CVE-2026-41445 (KissFFT) PASS.** `kiss_fftndr_alloc`: both-variable int overflow,
  32-bit binary. Required MULT-under-ADD fix + 32-bit build (`gcc -m32`).
- **CVE-2022-27114 (HTMLDoc) PASS.** `image_load_jpeg` + `image_load_png`: three-term
  `width*height*depth` product wraps 32-bit int. gcc preserves 32-bit MULT on x86-64.
- **Removed redundant HANDOFF files** (covered by ROADMAP session log).
- **ghidra-decomp upgraded to 1.5.6 (local).** `uv add` with path source for schema v9.

**Test status:** 492 unit (was 463), all pass. 15 CVEs: 12 PASS + 1 partial + 1 xfail + 1 skipped.

**Commits:**
- `ab9382a` feat: wire schema v9 arg_types into unguarded-stores (CVE-2020-12654 PASS)
- `919d76f` chore: remove redundant HANDOFF files
- `2b82c4b` test: CVE-2020-35738 WavPack PASS
- `320374c` feat: trace MULT under ADD chains in int-overflow checker (CVE-2026-41445 PASS)
- `8d540cb` test: CVE-2022-27114 HTMLDoc PASS

### Session 15 — Documentation, new CVE candidates

### Session 14 — Schema v9, offset-0 type disambiguation, mypy cleanup

**Completed:**
- **Schema v9 support.** `_SUPPORTED_SCHEMAS = {7, 8, 9}` in `model.py`. Schema 9
  (ghidra-decomp >=1.5.6) adds `arg_types` and `return_type` to CALL records. Accepted
  by loader, not consumed by detector yet.
- **O-2 offset-0 type disambiguation (DONE).** `capacity.py` tier 2c no longer
  blanket-skips alloc_map entries at field offset 0. `_base_type_from_key` extracts
  struct name from dest varnode type annotation and compares against `FieldCap.base_type`.
  No type info = still skipped (backward compat). 6 unit tests.
- **All 14 pre-existing mypy errors fixed.** `require_sink_fields()` on `CheckContext`
  validates and returns narrowed sink-level fields (raises `ValueError` if missing).
  Sink checkers (`guard_capacity_mismatch`, `unguarded`) use destructured locals. 4
  solving functions got `-> list[dict]` return annotations. `make test` fully green.
  8 unit tests for `require_sink_fields`.
- **README rewrite.** Updated intro to reflect all 6 detection strategies. Added
  "How Z3 fits in" section explaining bitvector proofs, signed wrap, compound guards,
  path verification, chain liveness. ghidra-decomp v1.5.6+ recommendation.
- **ROADMAP 6.2 updated.** Replaced "1-level depth" approach with criteria-based callee
  walk (not depth-limited) + Z3 symbolic return enhancement.
- **ghidra-decomp handoff.** Wrote `HANDOFF_high_fidelity_types.md` for richer type
  export — but ghidra-decomp 1.5.6 already implements it (schema 8 + 9). Work is
  binprobe-side only.

**Test status:** 463 unit (was 448), all pass. E2e unchanged (842 pass, 110 skip).

**Commits:**
- `20c6b1f` feat: schema v9 support, offset-0 type disambiguation, fix all mypy errors

### Session 13 — Doc audit, 9-arch e2e, CWE-789 attempted and reverted

**Completed:**
- Documentation audit: fixed 8 discrepancies across HANDOFF, README, CLAUDE.md, docs/.
- Three new e2e architectures: PowerPC 32 BE (102/104), MIPS64 LE (104/104),
  RISC-V 64 LE (all skipped — Ghidra `FUN_ram_*` naming). GOT/PLT callee name
  normalization in `model.py`. Register support for PowerPC SP, 64-bit variants.
  Result: 842 passed, 110 skipped, 0 failed across 9 arches.
- CWE-789 checker prototyped and reverted. "Variable size, no bound" fires on most
  `malloc(param)` calls. Needs interprocedural taint. Marked ABANDONED.

**Test status:** 448 unit, 842 e2e pass / 110 skip, 12 CVE integrated.

**Commits:** `c7ac4d8` version bump, `1feb505` arch expansion, `99bf4d5` docs fix.

### Session 12 — CWE-190 checker, 6-arch e2e, cross-arch fixes

**Completed:**
- CWE-190 integer overflow checker (`int_overflow.py`). Handles var*const, var+const,
  var<<const, both-variable multiplication. Z3 `Optimize` proves wrapping; guard
  checking suppresses safe cases. SARIF rule `integer-overflow-alloc` (CWE-190).
  CVE-2014-9766 (pixman) PASS, CVE-2026-102805 (stb_image_write) PASS,
  CVE-2015-5297 (pixman) xfail. 34 unit tests, 5 e2e cases.
- Multi-arch e2e expansion: x86-64, MIPS BE 32, ARM64, i686 added. Cross-arch fixes
  to chain_liveness, cmd_injection, capacity recovery. 104 tests × 6 arches.

**Test status:** 448 unit, e2e across 6 arches.

**Commits:** `39f1976` multi-arch + CWE-190, `538a35c` version bump.

### Session 10 — P-1 read-OOB sinks, E2E_CASE macro, U-Boot investigation, CWE-190 research

**Completed:**
- **P-1: Read-OOB sinks (CWE-125).** Added `memcmp`/`strncmp`/`strncasecmp`/`bcmp` to
  `SINK_SPECS`. New SARIF rule `read-oob` (CWE-125). `READ_OOB_SINKS` set also
  reclassifies `write`/`send`/`sendto`/`fwrite` from CWE-787 to CWE-125 (corrects
  misclassification). 3 e2e positives + 1 negative on MIPS + ARM.
- **E2E_CASE macro.** Replaced fragile `^long (\w+)\(` regex with explicit `E2E_CASE`
  macro on all 93 test functions. `test_no_unmarked_cases()` fails loud when any
  `pos_*/neg_*` function lacks the marker. Prevents silent test discovery failures.
- **U-Boot DHCPv6 investigation (commit 20209a62).** Built vulnerable binary (21MB
  sandbox mode). Decomped `dhcp6_parse_options` with `--include` (1 function in seconds).
  `memcmp` sink detected, length is variable. Detection fails for two reasons:
  (1) comparison sinks check only arg0 capacity, but vulnerable buffer is arg1
  (`sm_params.duid`); (2) struct_field_gap gives wrong capacity (4 bytes from offsets
  8..12 instead of real duid size). Dual-buffer check considered but parked — doubles
  false positive exposure with unreliable capacity recovery. Parked alongside mwifiex.
- **CWE-190 CVE research.** Best candidates: CVE-2014-9766 (pixman `height*stride` wrap),
  CVE-2022-25315 (libexpat `nameLen+rawNameLength` wrap). Dropped: CVE-2021-43527 (NSS,
  not integer overflow), CVE-2016-2108 (OpenSSL, buffer underflow).
- **ghidra-decomp audit.** Varnode type info already exported (`varnodes[].type`).
  `--include`/`--function` filters already exist. No ghidra-decomp changes needed.
- **Documentation.** CLAUDE.md updated: 4 detection strategies, struct_map.py,
  unguarded_stores.py, test index, SARIF rules. ROADMAP.md updated: P-1 DONE,
  CWE-190 CVE candidates, competitive table.

Also completed (late session 10):
- **CWE-78 command injection provenance checker.** Backward-slices command arg of
  system/popen/execve, classifies non-constant origins. Stack buffer fallback traces through
  sprintf/snprintf args. SARIF rule `cmd-injection-provenance` (CWE-78, level `note`).
  CVE-2026-36356 (MeiG GoAhead router) confirmed: `system() ← sprintf@00014338`.
- **Checker architecture refactor.** All 5 detection strategies as `Checker` subclasses in
  `pcode/checkers/` subpackage. `CheckContext` dataclass replaces `SinkContext`. Two scopes:
  sink (guard-mismatch, unguarded) and function (store-extent, unguarded-store, cmd).
  `--checker` CLI flag. `SolverGuardChecker` renamed to `GuardCapacityMismatchChecker`.
- **O-4: Removed GUARD_MIN.** `plausible_guard` now `0 < g ≤ GUARD_MAX`.
- **ghidra-decomp version bump** to `>=1.5.3`.

**Test status:** 405 unit, 195 e2e (3 skipped), 7 CVE PASS + 2 CVE skipped.

**Commits:**
- `f0314ff` feat: read-OOB sinks (memcmp, strncmp, strncasecmp, bcmp) + E2E_CASE macro
- `ae84ff0` feat: CWE-78 command injection provenance checker
- `f536566` fix: improve cmd injection origin tracing for sprintf→system pattern
- `0cdba68` fix: wire cmd injection findings into CLI output and no-sinks path
- `d115255` test: CVE-2026-36356 MeiG GoAhead command injection ground truth
- `56b2715` refactor: checker architecture — pcode/checkers/ subpackage + --checker CLI flag

### Session 11 — Z3 chain liveness validation for command injection

**Completed:**
- **Z3 chain liveness validation.** New `solving/chain_liveness.py` verifies tainted data
  survives from buffer writer (sprintf/snprintf) to command sink (system/popen). Models
  taint as QF_BV offset-range constraints. Collects intervening STORE ops and
  buffer-writing CALLs (memset, memcpy) between writer and reader. UNSAT = chain dead,
  finding dropped. Always-on (not behind a flag). Conservative on timeout.
- **Integration into cmd injection checker.** `_find_buffer_writers` and `_find_fmt_calls`
  now return `(origins, writer_info)` with writer sequence number and taint capacity.
  `check_cmd_injection` calls `check_chain_liveness` before building candidate. Dead chains
  silently dropped.
- **Unit tests.** 6 direct tests in `test_chain_liveness.py` (no writes, full memset kill,
  partial store survives, second sprintf kills, different buffer ignored, store outside range).
  3 integration tests in `test_cmd_injection.py` (chain killed no finding, chain live kept,
  partial overwrite kept).
- **E2E cases.** `neg_cmd_chain_killed` (memset overwrites buffer) and
  `pos_cmd_chain_partial` (single byte overwrite, chain survives).

**Test status:** 414 unit (was 405), all pass. E2E pending `make e2e`.

**Files created:**
- `src/binprobe/pcode/solving/chain_liveness.py` (164 lines)
- `tests/unit/solving/test_chain_liveness.py` (127 lines)

**Files modified:**
- `src/binprobe/pcode/solving/cmd_injection.py` (294→324 lines)
- `tests/unit/solving/test_cmd_injection.py` (199→271 lines)
- `tests/e2e/cases/sinks/sink_cmd.c` (34→55 lines)
- `tests/e2e/test_e2e.py` (+1 EXPECT entry)

### Session 9 — CVE pcode investigation, detect_in_func bug fix, CVE-2020-24490 PASS

**Completed:**
- **CVE pcode investigation:** Decompiled mwifiex.ko (13MB, 404 functions) and
  bluetooth.ko (9.6MB, 876 functions) with `ghidra-decomp --pcode --struct-map`.
  Inspected pcode shapes for all 3 xfailed CVE functions.
- **Root cause found:** `detect_in_func()` early-returned at line 66-72 when
  `find_sinks()` was empty. `check_store_extent` ran in that path but
  `check_unguarded_stores` did NOT — skipped entirely. All 3 CVE functions have
  zero CALL sinks (gcc inlined memcpy), so the STORE-based detector never ran.
- **Bug fix:** Added `check_unguarded_stores` to the no-sinks early return path
  in `detector.py`. 3-line addition.
- **CVE-2020-24490 (BleedingTooth):** Flipped from xfail to **PASS**. STORE group
  on `hdev/RDI:8` base (37 stores, offsets 2718-2767). Capacity 31 from struct_map
  `hci_dev` field lookup. Matches `HCI_MAX_AD_LENGTH` exactly.
- **CVE-2020-12653 + 12654 (mwifiex):** Still xfail but root cause now identified.
  `check_unguarded_stores` fires but recovers wrong capacity (1 byte). 12653: wrong
  struct_map type inference (LOAD-based pointer base). 12654: struct_field_gap gives
  minimal 1-byte gap from adjacent offsets in large 19-store group.
- **Test split:** `TestDedupSort` extracted from `test_pcode_detect.py` to
  `test_pcode_dedup.py` (400-line limit). New `TestNoSinksUnguardedStores` added.

**Test status:** 388 unit, 185 e2e, 6 CVE PASS + 2 CVE skipped.

**Commits:**
- `4676b43` fix: run check_unguarded_stores when no CALL sinks exist (CVE-2020-24490 PASS)
- `4493938` feat: recursive constant folding in guard bound extraction (O-5 DONE)

### Session 8 — --gdt/--struct-map passthrough, CVE DWARF rebuild, Phase 4.4

**Completed:**
- `--gdt` and `--struct-map` passthrough from CLI to ghidra-decomp. Cache invalidation
  on gdt mismatch.
- CVE kernel modules rebuilt with `CONFIG_DEBUG_INFO=y` (mwifiex 534KB→13.3MB,
  bluetooth 866KB→9.6MB). DWARF types now in struct_map but detection still failed
  (root cause found in session 9).
- Phase 4.4 structural e2e patterns: 8 new functions (multi-sink, multi-alloc, nested).

**Test status:** 380 unit, 185 e2e, 5 CVE PASS + 3 CVE skipped.

**Commits:**
- `6fc5638` feat: wire --gdt and --struct-map passthrough to ghidra-decomp
- `41f8ad8` test: rebuild CVE kernel modules with CONFIG_DEBUG_INFO=y
- `cdf3d3f` test: Phase 4.4 — structural e2e patterns
- `2b2eaf8` docs: session 8 handoff

### Session 7 — struct_field_capacity x86-64, CVE-2015-1863, v0.3.0

**Completed:**
- **struct_field_capacity rewrite:** Replaced PTRADD/PTRSUB-only approach with
  `resolve_pointer` internally. Now handles INT_ADD (x86-64), CALL return bases,
  and phi-merged pointers (MULTIEQUAL). Removed dead helpers (`_field_byte_offset`,
  `_is_param_varnode`, `base_varnode` import). 51 lines (down from 91).
- **CVE-2015-1863 (wpa_supplicant):** 5th CVE PASS. Unguarded memcpy in
  `p2p_add_device()` copies attacker SSID IE length (0-255) into heap
  `dev->oper_ssid[32]`. Capacity 36 via struct field gap 884..920 on CALL
  return base through phi node. Built with CONFIG_TLS=internal (no OpenSSL dep).
- **CI fix:** Added `GITHUB_TOKEN` auth to Ghidra release API call (was hitting
  60 req/hr unauthenticated rate limit).
- **Version bump:** 0.2.0 → 0.3.0. First GitHub release created.
- **CVE-2020-24490 (BleedingTooth):** xfail in session 7 — gcc x86-64 inlines
  memcpy. Flipped to PASS in session 9 (bug fix in detect_in_func early path).
- **Phase 4.1 done:** Last 2 missing negatives added (`neg_signed_guard_correct`,
  `neg_sprintf_no_finding`). sprintf stub + declaration. All 8 items covered.
- **Phase 4.2 done:** Stack local capacity fix for 32-bit targets. MIPS/ARM
  `resolve_pointer` returns unsigned 32-bit offsets (e.g. `0xFFFFFF78` for
  `-136`). Added sign-extension via `_sign_extend`/`_ptr_width`. New
  `pos_stack_overflow_cap128` PASS on MIPS + ARM.

**Test status:** 354 unit, 169 e2e (1 skip ARM lower_bound_guard), 5 CVE PASS +
3 CVE skipped (mwifiex x2 + BleedingTooth, all blocked on 6.6a).

**Commits** (merged to master):
- `51e036f` feat: extend struct_field_capacity for x86-64 patterns
- `8d8606c` test: CVE-2015-1863 wpa_supplicant P2P SSID heap overflow ground truth
- `10ee327` docs: update CLAUDE.md + ROADMAP.md for CVE-2015-1863
- `12a9362` chore: bump version to 0.3.0
- `6fb3110` fix: use GITHUB_TOKEN for Ghidra release API in CI
- `60ca8da` test: CVE-2020-24490 BleedingTooth advertising overflow (xfail)
- `6b9a1ed` docs: CVE-2020-24490 xfail — inlined memcpy, same as mwifiex
- `dfcbca3` test: Phase 4.1 done — signed guard + sprintf negatives
- `82e7ce1` fix: stack local capacity on MIPS/ARM — sign-extend 32-bit offsets
- `60dcafb` docs: Phase 4.2 done — stack buffer overflow positive confirmed

### Session 6 — Phase 5.3, sink wrappers, CVE-2020-8597, stack local capacity

**Completed:**
- **Phase 5.3 (underexercised functions):** 27 new tests across 3 files.
  `resolve_pointer` (8), `backward_slice` phi (3), `shared_varnodes` (2),
  `_stack_capacity` (6), `Confidence` rank + at_least (8).
- **Sink wrappers:** `os_memcpy`/`os_memmove`/`os_memset` (wpa_supplicant),
  `zmemcpy` (zlib) added to `SINK_SPECS`. 4 unit tests, e2e stubs + test cases
  (`sink_wrappers.c`).
- **RSP-relative stack local capacity:** `_is_stack_dest` recognizes RSP/ESP
  register bases. New `_stack_local_capacity` matches pointer offset against
  `abs(local.stack_offset)` for precise local — medium confidence. `_local_size`
  helper shared by both stack paths. 6 unit tests in `test_pcode_stack_local.py`.
- **CVE-2020-8597 (pppd):** 4th CVE PASS. `eap_request` unguarded copy
  (tautological guard), `eap_response` signed guard mismatch (INT_SLESS 0x10
  < capacity 0x100). Stack capacity 256 via RSP-relative offset matching.
- **ghidra-decomp >=1.3.0:** dep bumped from 1.1.0, required for `--alloc-map`.
- **neg_false_link e2e fix:** RSP stack capacity exposed hidden unguarded copy in
  test negative — added tight guard on `n` to maintain true negative status.

**Test status:** 348 unit, 162 e2e (1 skip ARM lower_bound_guard), 6 CVE PASS +
2 CVE skipped (mwifiex, blocked on 6.6a).

**Commits** (merged to master, pushed):
- `4f89d6d` test: Phase 5.3 — underexercised function coverage (27 new tests)
- `8deacdd` feat: add os_memcpy/os_memmove/os_memset/zmemcpy sink wrappers
- `1090ff1` feat: RSP-relative stack local capacity + CVE-2020-8597 ground truth
- `ce2c59c` docs: update CLAUDE.md for CVE-2020-8597 + stack local capacity
- `749a473` docs: update CLAUDE.md for sink wrappers + fix line counts
- `2672ed9` chore: bump ghidra-decomp dep to >=1.3.0
- `525fab2` fix: neg_false_link e2e case — add tight guard on n
- `f05736a` docs: update CLAUDE.md + ROADMAP.md for session 6
- `2e61f69` perf: skip xfail CVE scans — save ~15s in e2e suite

### Session 5 — Phase 3, Phase 4 partial, Phase 6.6, mwifiex CVEs

**Completed:**
- **Phase 3 (solver edge cases):** All 5 categories, 14 tests in
  `test_solver_edges.py`. 64-bit bitvectors, nested compound guards, multiple
  compares, bound arithmetic, signed exact-fit. No production code changes — all
  confirmed existing behavior is correct.
- **Phase 4.1 + 4.3 (e2e coverage):** 4 new positives (memset-only, strlcpy,
  strlcat, pread64), 6 new negatives (compound AND, copy_to_user, devm_kcalloc,
  strscpy, strlcpy, strcpy NUL-terminated). 5 new stubs in sink.h/stubs.c.
  Dropped `neg_signed_compound_exact` (compiler splits `&&` despite O0, signed
  wrap fires per-branch) and `pos_stack_overflow_cap128` (stack capacity recovery
  produces zero candidates — needs investigation).
- **Phase 6.6 (store-extent checker V1):** New detection pass in
  `pcode/solving/store_extent.py` (342 lines). Finds overflows where constant-sized
  writes through a param exceed the guard guarantee. Z3 `Optimize.minimize` on
  guard condition. CVE-2026-53921 flipped from xfail to PASS (guard guarantees 16,
  writes reach 29, gap 13). New SARIF rule `store-extent-overflow` (CWE-787).
  16 unit tests.
- **CVE-2020-12653 + CVE-2020-12654 (mwifiex):** Built mwifiex.ko from Linux v5.5
  in Docker. Both xfail: gcc x86-64 inlines memcpy — zero CALL ops in pcode.
  Store-extent V1 handles param dests but not struct-field dests. 7 other findings
  confirmed in the same module. New roadmap item 6.6a for struct-field destinations.

**Test status:** 251 unit, 148 e2e, 1 skip (ARM lower_bound_guard), 2 xfail
(CVE-2020-12653, CVE-2020-12654).

**Commits** (merged to master, pushed):
- `cf0e837` test: Phase 3 solver edge cases — 14 tests
- `f1a8cf2` docs: CLAUDE.md, ROADMAP.md for Phase 3
- `3452491` test: Phase 4 e2e coverage — 4 pos, 6 neg, 5 stubs
- `3b502fa` feat: store-extent checker — CVE-2026-53921 PASS
- `84d6f71` test: CVE-2020-12653 + CVE-2020-12654 xfail fixtures

### Session 4 — CVE-2026-53921 attempt, store-extent checker design, CVE triage

**Completed:**
- CVE-2026-53921 (odhcpd `build_ia`) investigated end-to-end. Binary built in Docker
  (Dockerfile: libubox + uci + libnl-tiny + odhcpd at vulnerable commit). Discovered
  that the bug is a constant-length memcpy (6 bytes) at fixed offset past the guarded
  region — not a variable-length copy. gcc inlines even at -O0 (builtin); -fno-builtin
  preserves the call but the constant-length pattern still doesn't match the solver.
  Test fixture added as xfail.
- Designed Phase 6.6 store-extent checker: detect overflows where STOREs through a
  parameter exceed what a sibling size-parameter guard allows. Motivated by this CVE
  plus protocol serializers generally.
- CVE-2022-37434 (zlib) reclassified from "wrong bound" to expected miss after reviewing
  the actual patch. Bug is unsigned underflow in a length ternary across multiple
  `inflate()` calls, not a simple guard mismatch.
- Rescanned mt_wifi.ko (new binary at ~/40ccc/), reviewed 108 confirmed candidates.
  Categorized by attack surface (OTA WiFi, ioctl, crypto internals).
- Triage of remaining CVE candidates: mwifiex pair (CVE-2020-12653 + 12654) and
  wpa_supplicant (CVE-2015-1863) identified as next quick wins.

**Test status:** 221 unit, 127 e2e, 1 skip (ARM lower_bound_guard), 1 xfail
(CVE-2026-53921).

**Files changed:**
- `tests/e2e/cve/CVE-2026-53921/` — binary + cve.toml (xfail)
- `tests/e2e/test_cve.py` — xfail reason passthrough
- `ROADMAP.md` — Phase 6.6 store-extent checker, CVE-8 reclassified, O-1 blocked,
  session 4 log

### Session 3 — Struct field gap, CVE-2017-14493, solver optimization

**Completed:**
- Struct field gap capacity (new module `struct_fields.py`, capacity tier 2b). Infers
  field size from PTRADD/PTRSUB offset gaps on the same base param. Handles x86-64
  (PTRADD), MIPS/ARM (PTRSUB), and named params.
- Solver false guard fix: guards with no bound constant or sub-capacity implausible
  constants return `"no_upper_bound"` instead of `None`. Prevents unevaluable guards
  from suppressing the unguarded copy checker.
- Z3 Solver+Optimize merge: single `Optimize.maximize` call per guard replaces
  separate `Solver.check()` + `Optimize.maximize()`. Halves Z3 sessions.
- CVE-2017-14493 (`dhcp6_maybe_relay`) flipped from xfail to PASS. Capacity 16 from
  struct field gap 152..168. Unguarded copy confirmed.
- Z3 path verification (new module `path_verify.py`). Encodes ALL dominating branch
  conditions as simultaneous Z3 constraints with symbolic bounds. Drops UNSAT candidates
  (false positives). Supports INT_EQUAL/INT_NOTEQUAL path constraints.
- Confidence.name display fix: CLI shows "high confidence" not "Confidence.high confidence".
- 17 new unit tests, 2 new e2e cases (`pos_unguarded_struct_field_cap16` on MIPS+ARM).
- Pre-existing B007 lint warning fixed (`_base_key` rename in capacity.py).
- Merged feature branches cleaned up (docs/prior-art, feat/wide-char-sinks,
  test/phase1-gaps-1.1-1.3 deleted from remote).

**Test status:** 221 unit, 127 e2e, 1 skip (ARM lower_bound_guard), 0 xfail.

**Commits** (merged to master):
- `7f9047c` feat: struct field gap capacity + CVE-2017-14493 confirmed
- `252f86b` perf: merge Solver+Optimize into single Optimize call per guard
- `74ff31e` docs: consolidate session 3 progress and open items into ROADMAP.md
- `f07108f` feat: Z3 path verification — simultaneous multi-guard feasibility check
- `ee8b843` fix: Confidence.name display

### Session 2 — Cross-func capacity, false guard detection, CVE-2017-14491

See git log `46ae755..77bec1e` for details. Cross-function capacity recovery
(alloc_map, caller-param walk, deref-local), false guard detection
(`"no_upper_bound"` / `solver_found_upper_bound` protocol), CVE-2017-14491
confirmed, version 0.2.0.

---

## Decisions (evaluated and ruled out)

Investigated during prior-art analysis, explicitly not pursuing.

### Noreturn filtering — SKIPPED
If code survived compilation after a "noreturn" call, it's in the binary for a reason:
compiler didn't know it was noreturn, or the function isn't truly noreturn (custom panic
wrappers, overridden exit). Suppressing findings on reachable code is worse than an extra
finding on dead code. Compilers already eliminate dead code after known noreturn calls.
cwe_checker's `NoreturnExtFunctionsPass` is their only relevant IR normalization — but it's
for LOW pcode. High pcode from Ghidra's decompiler has already been through optimization.

### cwe_checker's IR normalization — NOT APPLICABLE
11 passes for LOW pcode. Almost none apply to HIGH pcode (SSA, decompiler-optimized):
- SingleTargetIndirectCalls, ReplaceCallsToExtFns → high pcode already resolves
- SubregisterSubstitution → SSA eliminates register aliasing
- InputExpressionPropagation, DeadVariableElim → decompiler already did this
- TrivialExpressionSubstitution → Ghidra simplifies `a XOR a`, `a OR 0`
Only noreturn is marginally relevant (see above: skipped).

### BinAbsInspector's KSet domain — WRONG PARADIGM
Forward abstract interpretation. We do backward slicing from sinks. Would only be relevant
if we added forward analysis (Phase 6.6). Their Z3 usage (branch refinement) solves a
different problem.

### GhiHorn's Horn clause encoding — OVERKILL
Reachability via CHC with Z3 Spacer. Same opcode mapping as us but encodes entire function
CFG. We'd build dead-code filtering as a simple dominance check, not Horn clauses. CAST
handling has a known soundness issue (FIXME, treated as COPY).

### Karonte's taint-based detection — STRICTLY WEAKER
"Is length tainted?" is the entire overflow check. Guard handling removes taint on ANY
comparison — `n <= 999999` on a 16-byte buffer suppresses the finding entirely. No capacity
linking, no guard proof. Buffer size estimated from symbolic state cardinality.

### BinAbsInspector's low-pcode approach — SUPERSEDED
High pcode is better: SSA, named calls, no register aliasing, PTRADD/PTRSUB available.
Low pcode requires most of cwe_checker's normalization passes that we skip.

### Pre-compiled test binaries (BinAbsInspector) — BRITTLE
Address-pinned assertions break on recompilation. Compiling from source is strictly better
(we already do this).

### cwe_checker's signed-offset MemRegion — NOT A GAP
`BTreeMap<i64>` for negative stack offsets. Cleaner but not a correctness issue for us.

### cwe_checker's checker registration macro — NO VALUE
Manually maintained `vec![]` same as our `CHECKERS` list. `cwe_module!` is Rust boilerplate
reduction, not an architectural pattern.

---

## Property-Based Testing (Hypothesis)

Fuzz every layer of binprobe with randomly generated pcode inputs. Each property is an
invariant that must hold for ALL valid inputs — Hypothesis generates thousands of random
cases and shrinks failures to minimal reproductions. Integrated into `make test`.

Dependency: `hypothesis` (add to dev deps). Core deliverable: a `@composite` strategy
in `tests/unit/_pcode_strategies.py` that generates valid `Func` dicts with controllable
properties (num params, sink types, guard shapes, block topology).

### Tier A — IR Foundation (crash resistance)

| # | Property | Module | Input strategy |
|---|----------|--------|----------------|
| A1 | `Func.from_dict` on any valid pcode dict doesn't crash | `ir/model.py` | Random ops, blocks, calls, varnodes with valid schema shape |
| A2 | `input_vn`/`input_const` mutual exclusion | `ir/model.py` | Random `{"vn":...}` or `{"const":...}` dicts |
| A3 | Block 0 dominates all reachable blocks | `ir/cfg.py` | Random block graphs with valid pred/succ |
| A4 | `dead_preds` never adds dominance the live graph doesn't have | `ir/cfg.py` | Random graphs + random dead_preds subsets |
| A5 | `backward_slice` always terminates | `analysis/dataflow.py` | Random op chains with MULTIEQUAL cycles |
| A6 | `resolve_pointer` — same structural path, same result | `analysis/pointers.py` | Random PTRADD/INT_ADD chains |

### Tier B — Discovery (correct identification)

| # | Property | Module | Input strategy |
|---|----------|--------|----------------|
| B1 | Every returned sink has callee in SINK_SPECS | `analysis/sinks.py` | Random funcs with mixed known/unknown callees |
| B2 | Every returned alloc satisfies allocator heuristic | `analysis/allocs.py` | Random funcs |
| B3 | `noreturn_blocks` only marks blocks with NORETURN_FUNCTIONS | `analysis/noreturn.py` | Random call lists |
| B4 | `classify_sink_type` matches rules exactly | `solving/store_extent.py` | Random write tuples |
| B5 | `_dedup_sort` is idempotent | `detector.py` | Random candidate lists with duplicates |
| B6 | `plausible_guard(v)` matches `0 < v <= 0x1000000` | `solving/bounds.py` | Random ints |
| B7 | `bound_operand_const` folded constant matches naive eval | `solving/bounds.py` | Random arithmetic chains |
| B8 | `find_sinks` + `find_allocations` consistent | `analysis/` | Random funcs with known/unknown callees |

### Tier C — Solver (mathematical correctness)

| # | Property | Module | Input strategy |
|---|----------|--------|----------------|
| C1 | Guard < capacity with valid guard → UNSAT | `solving/solver.py` | Random cap/guard where guard < cap |
| C2 | `_min_trigger` result in [2, 2^width), matches formula | `solving/int_overflow_prove.py` | Random (kind, factor, width) |
| C3 | `_prove_wrap` with const_factor <= 1 for MULT → None | `solving/int_overflow_prove.py` | Edge-case factors |
| C4 | Overwrite between writer and sink kills chain liveness | `solving/chain_liveness.py` | Random writer/overwrite/sink sequences |
| C5 | `struct_field_capacity` = min gap between adjacent offsets | `analysis/struct_fields.py` | Random offset patterns |

### Tier D — Integration (detector invariants)

| # | Property | Module | Input strategy |
|---|----------|--------|----------------|
| D1 | No CALL sinks + no STOREs → zero candidates | `detector.py` | Random funcs with only arithmetic ops |
| D2 | 3+ params, raw STOREs only, no copy sinks → suppressed | `solving/store_extent.py` | Random 3-param functions |
| D3 | Guard == capacity (exact fit) → no overflow | `detector.py` | Random exact-fit functions |

### Crash paths to fuzz

These are specific inputs known to reach unchecked code:

- `BitVec("x", 0)` from `size=0` varnodes → Z3 crash
- `struct_map.infer_type({})` → division by zero on empty offsets
- `_build_condition` with deep non-cyclic chains → stack overflow
- `helpers.py:build_branches` on CBRANCH with != 2 successors → IndexError
- `struct_fields.py:47` — empty `higher` list → IndexError
- `int_overflow_prove.py` — `const_factor=0` for MULT → division by zero
- `solver.py:_build_condition` — negative or zero varnode size → negative BitVec width

### mkfunc strategy gaps (must cover in Hypothesis)

Current `mkfunc` builder always produces:
- schema_version 7 only (never 8/9 — no `arg_types`, no pointer markers)
- No `rodata` entries
- No `storage`/`highvar` on varnodes unless explicit
- No `loop_header` or `back_edges` in blocks
- Fixed function name "t", entry "00001000"
- Single-function only (no callgraph/caller context)

The Hypothesis strategy must generate all schema versions and optional fields to cover
real-world pcode shapes that hand-crafted tests miss.
