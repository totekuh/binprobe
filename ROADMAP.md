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
| CVE ground-truth testing (17 PASS: CVE-2017-14491/14493, CVE-2020-8597, CVE-2026-53921, CVE-2015-1863, CVE-2020-24490, CVE-2026-36356, CVE-2014-9766, CVE-2026-102805, CVE-2020-12653/12654, CVE-2020-35738, CVE-2026-41445, CVE-2022-27114) | Nobody tests against known CVEs |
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
  ARM64, x86-64, i686, PowerPC 32 BE, MIPS64 LE, RISC-V 64 LE. 1577 e2e
  passed, 263 skipped, 0 failed (9 arches + 5 compiler configs). Required
  fixes to chain_liveness, cmd_injection, capacity recovery, GOT/PLT callee
  name normalization, CALLOTHER handling, and MIPS type dispatch.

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
  125 cases × 9 arches + 5 compiler configs = ~1812 parametrizations.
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
- **Status:** 15 CVEs integrated, 17 PASS + 1 skipped. SHA-256 hash verification on all binaries. Runs under `make e2e`.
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

## Phase 8: Code Quality Audit (Session 17)

10-agent parallel code review across the full codebase. 33 bugs, 112 risks,
19 questions, 19 nits. 17 bugs fixed (session 19), 16 remaining. Organized by
root cause cluster, severity-ranked within each. Every finding includes
file:line and concrete failure scenario.

### Systemic Root Causes

Three patterns account for ~60% of bugs:

1. **Sign handling.** `abs()`, unsigned constants, and missing sign-extension
   appear in 5 modules. Stack offsets and pointer arithmetic silently produce
   wrong values. Affects: `callers.py`, `unguarded_stores.py`, `capacity.py`,
   `struct_fields.py`, `int_overflow.py`.

2. **Silent drops.** Failed encoding, oversized slices, implausible bounds, and
   unencodable conditions are dropped as None/empty-set instead of propagated as
   "unknown". Under negation or absence checks, this flips the analysis
   direction. Affects: `solver.py`, `path_verify.py`, `helpers.py`, `bounds.py`.

3. **backward_slice over-reach.** Default `backward_slice` follows LOAD address
   inputs, crossing object boundaries. Capacity, field matching, and
   suspect-unknown filtering all inherit false links. Affects: `capacity.py`
   (3 bugs), `pointers.py` (1 bug).

---

### 8.1 Bugs — Sign/Unsigned Constant Handling

**8.1a** `callers.py:181,295` — **FIXED (session 20).** Sign-extend
stack offsets in `_resolve_deref_local` (byte_size from input) and
`_arg_capacity` (arch pointer width). Unsigned `0xFFFFFFCC` now correctly
becomes `-52`.

**8.1b** `unguarded_stores.py:61` — **FIXED (session 20).** Negative
offsets rejected instead of `abs()`'d. Positive offsets used directly.

**8.1c** `caller_types.py:62` — **FIXED (session 19).** `replace("*", "")`
stripped all stars. Single-pointer gate + prefix stripping for struct/const/
volatile. 23 unit tests.

**8.1d** `int_overflow.py:98` — **FIXED (session 19).** High-bit INT_ADD
constants (subtraction) skipped. 8 unit tests.

**8.1e** `capacity.py:195` — `abs()` on both sides of stack offset comparison.
`+0x10` and `-0x10` alias. Write at positive offset +0x10 matches local at
negative offset -0x10 (exact match, medium confidence returned).
**Impact:** FP — wrong capacity from wrong stack local.
**Fix:** Compare signed offsets with sign-extended `ptr_offset`.

**8.1f** `struct_fields.py:41` — `abs()` applied to signed offsets. `-8` and
`+8` collapse to same value. `higher` comparison wrong across sign boundary.
**Impact:** FP — wrong struct field gap capacity.
**Fix:** Compare signed values; use abs only for returned gap.

---

### 8.2 Bugs — backward_slice Over-Reach

**8.2a** `capacity.py:257` — Direct tier dest slice uses default
`backward_slice(func, sink.dest_vn)` which crosses LOAD addresses.
`f = kzalloc(sizeof *f); f->buf = dst; memcpy(f->buf, src, n)` makes dest
slice reach `kzalloc` return. Struct size reported as buffer capacity at HIGH
confidence.
**Impact:** FP — struct allocation size confused with field capacity.
**Fix:** `backward_slice(func, sink.dest_vn, opaque={"LOAD"})`.

**8.2b** `capacity.py:230` — `_drop_suspect_unknown` slices length with default
`backward_slice`. Context-pointer pattern `p = acme_alloc(ctx, 2048);
memcpy(p, src, ctx->len)` puts `ctx` in `len_slice`, real 2048-byte alloc
dropped. Suspect/non-suspect misclassification inverted.
**Impact:** FN — real alloc dropped, falls to weaker tier.
**Fix:** `backward_slice(func, sink.length_vn, opaque={"LOAD"})`.

**8.2c** `capacity.py:268` — Direct tier ignores dest offset from alloc return.
`p = kmalloc(64); memcpy(p + 32, src, 40)` reports capacity 64 at HIGH. Real
capacity is 64-32 = 32, so 8-byte overflow missed.
**Impact:** FN — overflow missed when dest is offset from alloc base.
**Fix:** `base, off = resolve_pointer(func, sink.dest_vn)`. Capacity =
`size - off`. Drop if <= 0. Same fix needed at out-param L279.

---

### 8.3 Bugs — Condition Tree / Slice Silent Drops

**8.3a** `solver.py:106` — None sub-terms silently dropped from AND/OR in
`_build_condition`. Under `BOOL_NEGATE`:
- `Not(AND(A, dropped))` becomes `Not(A)` — too narrow, misses feasible paths (FN)
- `Not(OR(A, dropped))` becomes `Not(A)` — too wide, admits infeasible paths (FP)
**Impact:** FP and FN depending on guard topology.
**Fix:** Propagate "unknown" upward. Return None for whole tree, or encode
unknown as fresh unconstrained Bool only in positive polarity. Never drop.

**8.3b** `path_verify.py:88` — Same pattern. AND/OR arms that fail to encode
are dropped (L94-101), and `seen` (L47-48) returns None on revisit. Dropping OR
arm over-constrains: `if (len<4 || flag) memcpy(buf,src,len)`, cap 8. Encodes
`len<4 ∧ len>8`, UNSAT. Real overflow dropped.
**Impact:** FN — real overflows killed by path verification.
**Fix:** Replace each unencodable arm with fresh unconstrained Bool.

**8.3c** `path_verify.py:186` — **FIXED (session 19).** Z3 `unknown` now
keeps candidate (conservative). 5 unit tests.

**8.3d** `helpers.py:38` — **FIXED (session 19).** None sentinel from
SliceTooLarge. All 7 caller sites updated (unguarded suppresses, guard-mismatch
skips, detector skips sink). 10 unit tests.

---

### 8.4 Bugs — Chain Liveness False Kills (CWE-78)

**8.4a** `chain_liveness.py:83` — **FIXED (session 19).** Unresolvable dest
returns None (no kill). CALL path also fixed (break instead of off=0).
4 unit tests.

**8.4c** `chain_liveness.py:122` — **FIXED (session 19).** Negative offset
no longer clamped to 0. `_write_offset` returns negative values, callers
skip writes below buffer. 4 unit tests.

**8.4b** `chain_liveness.py:89` — Writes collected by seq range only, no
dominance check. `memset` inside conditional branch that may not execute counts
as must-kill and drops real chain.
**Impact:** FN — conditional writes treated as unconditional kills.
**Fix:** Only count writes whose block dominates the sink (or on all paths).

**8.4c** `chain_liveness.py:122` — CALL write below taint buffer (negative
offset, same base) clamped to offset 0, counted as killing taint. Same
false-dead-drop as 8.4a.
**Impact:** FN — negative offset creates fake kill range.
**Fix:** `continue` instead of clamping.

**8.4d** `chain_liveness.py:124` — **FIXED (session 19).** Only
`_EXACT_LENGTH_WRITERS` (memset/memcpy/memmove/strncpy) contribute kill
ranges. Variable-length writers (snprintf/strlcpy/etc) skipped. 5 unit tests.

---

### 8.5 Bugs — Integer Overflow Safe-Max Off-by-One

**8.5a-c** — **FIXED (session 19).** MULT safe_max `((1<<w)-1)//c`, ADD
safe_max `(1<<w)-c-1`, both-variable guard `and` not `or`. Fixed in both
`int_overflow.py` and `int_overflow_prove.py`. 6 unit tests + 19 existing
tests updated.

---

### 8.6 Bugs — Solver Encoding

**8.6a** `solver.py:84` — Length-side operand replaced by bare `len_bv`, def-
chain discarded. `len+0x10 < 0x100` with cap 0xF0 encoded as `len < 0x100`
(max 0xFF > 0xF0). Real max is 0xEF (safe).
**Impact:** FP — guard arithmetic not encoded.
**Fix:** Encode length-side expression (fold +/- const, handle truncation) or
return "unencodable" when operand is not bare length varnode.

**8.6b** `bounds.py:64` — When variable part of arithmetic op is opaque (LOAD,
param, CALL), `_fold_const` sets `base = 0`, returns bare constant. `x + 0x10`
with unknown `x` folds to `0x10`. Fabricated guard bound passes
`plausible_guard`.
**Impact:** FP — phantom guard from fabricated constant.
**Fix:** Return None when `var_vn` does not fold. Use explicit `None` check
(0 as real base collides with unknown sentinel).

**8.6c** `int_overflow.py:94` — **FIXED (session 19).** Guard
`const_val >= width` before `1 << const_val`. 5 unit tests.

---

### 8.7 Bugs — Allocator Misclassification

**8.7a** `allocs.py:124` — **FIXED (session 19).** `kmem_cache_alloc`,
`kmem_cache_alloc_node`, `kmem_cache_zalloc` added to SKIP_ALLOCATORS.
`kmem_cache_alloc_trace` spec'd with size at arg 2. 10 unit tests.

**8.7b** `allocs.py:152` — **FIXED (session 19).** Early SKIP_ALLOCATORS
guard before out-param fallback. Added `alloc_pages`. 7 unit tests.

**8.7c** `capacity.py:283` — **FIXED (session 19).** Tier 2 now uses
filtered alloc list. Dead `all_allocs` variable removed. 3 unit tests.

---

### 8.8 Bugs — Other

**8.8a** `pointers.py:67` — **FIXED (session 19).** `resolve_pointer` now
follows all phi arms, returns base only when all agree. Visited set prevents
cycle recursion. 11 unit tests.

**8.8b** `sinks.py:44` — Wide-char sinks (`wmemcpy`/`wmemmove`/`wmemset`/
`wcsncpy`/`wcsncat`) take element counts, not bytes. Length compared to capacity
in bytes is understated by sizeof(wchar_t) (4 on Linux ELF).
**Impact:** FN — wide-char overflows missed.
**Fix:** Add per-entry element-width multiplier (`length_multiplier = 4` or
arch-derived) for wide sinks.

**8.8c** `detector.py:244` — `_global_*` module globals set in parent, read in
`_detect_file`. Under `spawn`/`forkserver` start methods (default on Linux
3.14+, macOS/Windows), workers don't inherit them. `jobs>1`: `_global_field_caps`,
`_global_struct_map`, `_global_caller_ctx`, `_global_enabled_checkers` are None.
Capacity tiers, struct-map checks, caller walks silently degrade.
**Impact:** FN — silent degradation with multiprocessing on modern Python.
**Fix:** `ProcessPoolExecutor(initializer=..., initargs=...)` or per-call args.

**8.8d** `unguarded_stores.py:203` — `_is_guarded` treats ANY dominating
CBRANCH whose cond slice touches length and contains any `INT_*LESS*` compare
against constant >= 16 as a guard. Ignores polarity and whether write sits on
guarded side. `if (len >= 16) log(); memcpy_inlined(buf, src, len)` suppressed.
No false-guard handling (CVE-2017-14491 class).
**Impact:** FN — false guards suppress real findings.
**Fix:** Require write on edge where compare rejects oversize lengths. Or route
through same solver bound check as CALL checker.

**8.8e** `alloc_map.py:177` — **FIXED (session 19).** INT_SUB constant fold
now computes `c1 - c2`. 5 unit tests.

**8.8f** `scan.py:199` — **FIXED (session 19).** Progress to stderr when
`--sarif` or `--json-output` active. 10 unit tests.

**8.8g** `cache_cmd.py:54` — **FIXED (session 19).** SHA-256 regex filter
in cache clear/list. `results/` and non-hash entries preserved. 4 unit tests.

**8.8h** `results_cmd.py:207` — **FIXED (session 19).** Added display
helpers for cmd-injection and int-overflow types in `_print_verified`.
8 unit tests.

---

### 8.9a-pre: E2E Gap Analysis (Session 19) — ALL FIXED (Session 20)

48 e2e failures, 5 unique root causes. All fixed in session 20.

**E2E-1: `pos_int_overflow_add_large` — DONE (11 failures)**
Added INT_SUB to `_ARITH_OPS`. `_extract_operands` converts `INT_SUB(var, c)`
to equivalent `INT_ADD` with addend `2^w - c`. **Files:** `int_overflow.py`.

**E2E-2: `pos_store_extent_memcpy_sink_cap64` — DONE (12 failures)**
New `field_gap_at_offset` in `struct_fields.py` recovers buffer capacity from
struct field gaps (works at offset 0). Store_extent uses it as `alloc_size`
when it exceeds `guard_min`. **Files:** `store_extent.py`, `struct_fields.py`.

**E2E-3: `pos_store_extent_store_group_cap32` — DONE (12 failures)**
Cross-pointer dominance fallback: when `guard_reaches_writes` returns False,
accept guard if its CBRANCH dominates ALL write blocks. Guard dict now carries
`cbr_block`. **Files:** `store_extent.py`.

**E2E-4: `pos_store_extent_beyond_struct_cap256` — DONE (12 failures)**
struct_map OOB: when struct_map confirms `max_offset > struct_size`, report
`alloc_size = max_offset` with `capacity_source="struct_map"`.
**Files:** `store_extent.py`.

**E2E-5: `pos_store_extent_same_param_cap64` — DONE (1 failure)**
Sign-extend pointer displacements in `resolve_pointer` via `_sign_extend_const`.
Also fixed 8.1a in `callers.py` (`_resolve_deref_local` + `_arg_capacity`).
**Files:** `pointers.py`, `callers.py`, `capacity.py`.

---

### 8.9 Risks — Solver / Z3

**8.9a** `solver.py:241` — Signed lower-bound guard `(int)len > 5` admits
`INT_MAX` under unsigned maximize, reported as "bounded". Suppresses unguarded
path and reports wrong guard class.
**Fix:** For signed compares, return `"no_upper_bound"` when
`max_len == 2**(width-1)-1`.

**8.9b** `solver.py:80` — `plausible_guard` cap (16 MiB) gates encodability,
not just bound quality. Valid guard `len <= 0x2000000` (32 MiB) returns None
from `_build_condition`. Unguarded checker may fire on bounded copy.
**Fix:** Scale plausibility cap to width/capacity. Separate from encodability.

**8.9c** `solver.py:82` — `BitVecVal(bound_val, width)` truncates silently
when `bound_val >= 2**width`. 8/16-bit length with 16 MiB-bounded constant
encodes `len < 0`, unsat, returns None (FN).
**Fix:** Check `bound_val < 2**width` before encoding.

**8.9d** `solver.py:193` — Two sources for which operand is length. Early check
uses `len_idx` (param), `_build_condition` uses `len_idx_map`. If they disagree,
early check reads length side as bound, may return `"no_upper_bound"` for wrong
operand.
**Fix:** Assert `len_idx_map[(cmp_op.seq, len_idx)]` is True on entry.

**8.9e** `solver.py:198` — Return type is `str | dict | None`. `"no_upper_bound"`
is truthy, so any `if result:` caller treats it as a finding.
**Fix:** Return typed sentinel or dataclass.

**8.9f** `solver.py:205` — "cond not encodable" (L205), "unsat" (L217), and
"tight" (L223) all return None. Callers cannot distinguish "guard proves safe"
from "reasoning gave up".
**Fix:** Distinct return values for each.

**8.9g** `solver.py:212` — `Optimize()` has no timeout. `opt.check()` returning
`unknown` collapses to None (L217), silently dropping candidate.
**Fix:** `opt.set("timeout", ms)`. Return explicit unknown.

**8.9h** `solver.py:230` — `signed`, `guard_const`, `inclusive` derive from
`cmp_op`, but Z3 solved `cond_vn`. If `cond_vn` is compound tree, reported
fields describe different compare than the one that bounded `max_len`.
**Fix:** Derive from compare(s) actually encoded, or assert `cond_vn`'s def
op is `cmp_op`.

**8.9i** `solver.py:57` — `depth > _MAX_WALK` and `vn_id in seen` return None
with no signal, same drop path as 8.3a. Deep guard chains (>64) silently
become "no guard".
**Fix:** Mark unknown and propagate.

**8.9j** `bounds.py:42` — Transparent ops return source constant unchanged.
`SUBPIECE(c, k)` ignores byte offset `k`. `INT_SEXT` of negative sub-width
const not sign-extended.
**Fix:** Return None for SUBPIECE with nonzero offset and for SEXT, or
implement truncation/extension.

**8.9k** `bounds.py:53` — When both inputs are constant, loop keeps only last
const and sets `var_vn=None`. `(c1 + c2)` folds to `c2`.
**Fix:** Fold both constants, or return None.

**8.9l** `bounds.py:67` — No width masking. INT_MULT/LEFT/SUB use Python big
ints. `0x80000001 * 2` gives `0x100000002` (should wrap to 2 at 32-bit).
Wrapped small value accepted.
**Fix:** Mask to operand width, or return None outside `[0, GUARD_MAX]`.

**8.9m** `path_verify.py:121,139,155` — `backward_slice` raises
`SliceTooLarge` uncaught. One big function aborts or drops candidate.
**Fix:** Catch, return None.

**8.9n** `path_verify.py:143` — Unpacks `succ` assuming len 2. Blocks with
other succ lengths raise ValueError.
**Fix:** `if len(succ) != 2: continue`.

**8.9o** `path_verify.py:144` — When `true_block == false_block`,
`sink_on_true` picked arbitrarily, non-constraining branch emits real
constraint, wrong UNSAT.
**Fix:** `if true_block == false_block: continue`.

**8.9p** `path_verify.py:180` — No Z3 timeout on `Optimize`. Nonlinear BV can
hang worker indefinitely.
**Fix:** `opt.set("timeout", N)`, map timeout to None.

**8.9q** `path_verify.py:183` — `BitVecVal(capacity, width)` silently truncates
when capacity >= 2^width, giving spurious SAT/UNSAT.
**Fix:** Return None early if capacity doesn't fit.

**8.9r** `int_overflow.py:138` — `varnode_size(...) or 4` silently assumes
32-bit when size unknown. On 64-bit targets claims wraps at 2^32 (FP) and gets
guard boundaries wrong.
**Fix:** Skip candidate when size unknown.

**8.9s** `int_overflow.py:257` — `opt.check() != sat` treats Z3 `unknown` as
"guard proves safety", silently suppresses finding. No timeout set.
**Fix:** Gate on `== unsat`. Set timeout.

---

### 8.10 Risks — IR / Model

**8.10a** `model.py:103` — Missing `blocks` defaults to `[]` silently (unlike
`ops` which hard-requires). Dominators returns `{}`, all guards invisible,
spurious unguarded findings.
**Fix:** Raise ValueError when `blocks` absent (same as `ops`). Same for
`varnodes` (L102).

**8.10b** `model.py:119-121` — `function`, `entry`, `arch` default to `""`
silently. Empty `entry` disables entry-block match (cfg.py:18-22). Empty
`name`/`entry` propagate into callgraph keys and finding addresses.
**Fix:** Require `function` and `entry` like `ops`, or raise on empty.

**8.10c** `model.py:108-111` — `defmap` keeps last def on duplicate varnode
output. `def_op` returns arbitrary def for non-SSA input. All downstream
analysis trusts it.
**Fix:** Detect duplicates in `from_dict`, raise. Same for duplicate `vn` ids
(L102) and duplicate `addr` (L105).

**8.10d** `cfg.py:20-25` — Entry-block selection relies on `block["start"]`
matching `func.entry` exactly. On mismatch (0x prefix, padding, absent key)
silently falls back to first no-pred block. Wrong dominance root corrupts
all queries.
**Fix:** Raise/warn when entry address doesn't match any block start.

**8.10e** `cfg.py:85-96` — When `dead_preds` filters all predecessors of a
block, `new` becomes `set()`, block treated as unreachable (dom = {self}).
Such blocks are dead at runtime but no caller marks them dead. Sinks in them
produce findings for unreachable code.
**Fix:** Export dead-block set. Let detector/path_verify skip sinks in them.

**8.10f** `cfg.py:91` — `dom.get(p, set(all_ids))` silently ignores a
predecessor id not in `blocks_by_id`. Dropping real incoming path makes
dominance too strong, false negatives.
**Fix:** Raise on dangling pred/succ ids in `from_dict` or
`compute_dominators`.

---

### 8.11 Risks — Capacity / Allocation

**8.11a** `capacity.py:180` — `ptr_offset == 0` early-return skips stack-local
match for buffer at frame base. Falls through to heap/largest-local fallbacks.
**Fix:** Only bail on `base_key is None`.

**8.11b** `capacity.py:279` — Out-param tier returns smallest match at HIGH
confidence, while other tiers take largest at LOW. Policy inconsistent.
**Fix:** One policy. Don't return high on min-of-several.

**8.11c** `capacity.py:344` — Cross-func tier checks dest base type only for
offset 0. For offset != 0, any struct's alloc at that offset is trusted.
**Fix:** Apply `base_type == dest_type` gate for all offsets.

**8.11d** `capacity.py:357` — Tier 3 (unlinked heap fallback) runs for stack
destinations before stack extent fallback at L367. Stack buffer gets unrelated
heap alloc size at low confidence.
**Fix:** Skip tier 3 when `is_stack`.

**8.11e** `capacity.py:87` — `fields.setdefault(field, a["size"])` makes first
alloc win silently when several allocs store to one field with different sizes.
**Fix:** Collect sizes per field, take max at low confidence.

**8.11f** `capacity.py:83` — `allocation_fields` runs unguarded
`backward_slice` per alloc x store with no `SliceTooLarge` catch.
**Fix:** `opaque={"LOAD"}`, catch `SliceTooLarge`, hoist slices per store.

**8.11g** `allocs.py:37` — Kernel size-first variants lack ALLOC_SPECS entries:
`kzalloc_node`, `kcalloc_node`, `kmalloc_array_node`, `kvmalloc_node`,
`kvmalloc_array`, `krealloc_array`, `vmalloc_user`, `__vmalloc`. Fall to
lone-constant guessing (can pick wrong arg).
**Fix:** Add specs with correct size/count positions.

**8.11h** `allocs.py:130` — `_lone_const_size` accepts any constant in
[1, 0x10000000], including 32-bit global addresses (0x400000-0x10000000 on
MIPS/ARM). Const pointer arg next to variable size yields address as capacity.
**Fix:** Exclude constants matching known section/rodata addresses or require
const in size position.

**8.11i** `allocs.py:146` — `"alloc" in name` matches `dealloc`-family and
`*_alloc_free`. `dealloc_buf(ctx, 16)` yields 16-byte phantom alloc.
**Fix:** Exclude names containing `dealloc`, `free`, `unalloc`.

**8.11j** `alloc_map.py:55` — Alloc_map sizes not range-checked. Size of 0 or
negative reaches `pick_field_cap`, capacity 0, every write flagged.
**Fix:** `1 <= size <= 0x10000000` at load, drop otherwise.

**8.11k** `alloc_map.py:96` — `pick_field_cap` ignores config-backed siblings.
Concrete small record wins over larger variable-size allocation, understating
capacity. `None` base_type excluded from type-disagreement test.
**Fix:** Return None when variable-size sibling exists. Treat None as own class.

**8.11l** `alloc_map.py:106` — `SUBPIECE` and `INDIRECT` folded as identity.
`SUBPIECE(x, k)` with k != 0 is not x. Folded floor wrong.
**Fix:** Remove `SUBPIECE` from `_PASSTHROUGH`, or fold only when offset 0
and size >= input size.

**8.11m** `alloc_map.py:162` — `_const_fold` recursion has no depth bound. Long
pcode chains raise `RecursionError` uncaught by `resolve_variable_cap` (only
catches `SliceTooLarge`).
**Fix:** Explicit depth/iteration cap returning None.

---

### 8.12 Risks — Pointers / Struct Fields

**8.12a** `pointers.py:85` — `INT_SUB(const, ptr)` (const in input 0) takes
`vns[1]` branch and folds `disp = -consts[0]`, giving `ptr - c`. Real value
is `c - ptr`. Wrong key/offset.
**Fix:** Only fold when constant is operand 1. Otherwise return opaque.

**8.12b** `pointers.py:90` — Base + variable index (`INT_ADD(x, y)` no
constant) always follows `vns[0]`. Pcode doesn't guarantee operand order.
Scaled index can be taken as base.
**Fix:** Resolve both operands. Return base only if exactly one resolves to
real base.

**8.12c** `pointers.py:104` — Unknown ops (INT_AND alignment masks, PIECE)
become `"<opcode>@<addr>"`. Same pointer at two op sites never matches. Also
`addr` may be None, giving `"X@None"` collisions.
**Fix:** Treat `INT_AND` with constant mask as transparent. Count unhandled
opcodes.

**8.12d** `pointers.py:139` — `dest_fields` collects field for every LOAD
anywhere in dest slice, including index/length paths. Over-broad field set
causes false capacity links.
**Fix:** Restrict LOAD-field collection to pointer-value path only.

**8.12e** `struct_map.py:36` — Duplicate offsets (unions) overwrite. Last
member's size used, not max. Undersized capacity on union fields.
**Fix:** Keep max size per offset or store all members.

**8.12f** `struct_map.py:118` — `"size": null` in JSON makes `.get("size", inf)`
return None. `None < float` raises TypeError on score tie.
**Fix:** `or float("inf")`.

**8.12g** `struct_fields.py:43` — Every constant-offset add on same base treated
as field boundary. Byte-buffer parsing offsets yield fake 4-byte capacity.
**Fix:** Gate on struct_map type or require field-aligned offsets.

---

### 8.13 Risks — Callers / Interprocedural

**8.13a** `callers.py:60` — Module-global `_func_cache` unbounded, keyed by
path only. Re-decomp to same path serves stale `Func`. Memory grows unbounded.
**Fix:** Key by `(path, mtime)` or clear per scan.

**8.13b** `callers.py:107` — `base_varnode` follows only `inputs[0]` for
MULTIEQUAL/INDIRECT. For base+index ADD, takes first operand. Wrong root if
index comes first.
**Fix:** Check both operands for param/stack root.

**8.13c** `callers.py:155` — For LOAD-derived dests, `dest_fields` returns
offset inside loaded object, not inside param. `param_candidates` passes wrong
`write_off`, `_usable` computes wrong remaining size.
**Fix:** Use direct param offset, or drop nested base_keys.

**8.13d** `callers.py:225` — `find_caller_pcode` globs entire `functions/`
dir on every call. Runs per candidate x caller x frame. O(n^2) on large
decomps.
**Fix:** Build name-to-path index once per decomp_dir.

**8.13e** `callers.py:294` — `backward_slice` raises `SliceTooLarge` uncaught.
One oversized caller slice aborts detection for entire function/file.
**Fix:** Catch, return None.

**8.13f** `caller_types.py:92` — Unreadable callers skipped, consensus taken
over remainder. "All callers agree" is not what is computed.
**Fix:** Fail closed when any caller is unreadable.

**8.13g** `caller_types.py:108` — Callers passing primitive (`u8 *`) dropped
from `types_seen` instead of counted as disagreement. One typed caller among
generic callers returns struct type.
**Fix:** Treat primitive as disagreeing type.

---

### 8.14 Risks — Store-Extent / Unguarded-Stores Checkers

**8.14a** `store_extent.py:37` — `_find_param_varnodes` keeps only
`storage.kind == "register"`. Stack-passed size/buffer params invisible.
**Fix:** Also accept stack-storage params.

**8.14b** `store_extent.py:162` — When writes dominated on both true and false
edges, polarity silently set to true, proof runs on wrong branch.
**Fix:** Check each polarity separately or skip.

**8.14c** `store_extent.py:310` — `extent = _max_extent(write_list)` covers ALL
writes in base group including unconditional ones not gated by guard branch.
**Fix:** Compute extent only over writes dominated by guard's sink edge.

**8.14d** `store_extent.py:314` — Struct-size suppression ignores guard.
Writes fitting inside known struct dropped even when guard-admitted buflen is
smaller than extent.
**Fix:** Only suppress when guarded sibling is not buffer's capacity.

**8.14e** `store_extent.py:342` — 3+ param guard-relevance dataflow check
skipped for copy groups (`not has_copy`, L342). Docstring says opposite.
**Fix:** Run for copy groups too, or fix docstring.

**8.14f** `store_extent.py:351` — Ratio filter `extent > guard_min * 16` drops
real copies (guard 0x10, memcpy 0x100+). No per-write justification.
**Fix:** Replace with dataflow relevance check, or tighten to cross-pointer
pattern only.

**8.14g** `unguarded_stores.py:255` — Candidate fires whenever capacity
recovered and no guard found. Nothing compares write reach against capacity.
`reach` not recorded.
**Fix:** Compute reach, suppress when `reach <= capacity`.

**8.14h** `unguarded_stores.py:82` — `_find_copy_length_vns` keeps only
LOAD-defined varnodes. Length from register param or phi loop counter yields
empty set, group skipped (FN). Base-pointer LOADs in dest slice count as
"length" (FP-to-FN on unrelated guard).
**Fix:** Derive length vns from index term of address, not every LOAD in slice.

**8.14i** `unguarded_stores.py:107` — `global_field_caps` parameter accepted,
passed, never read. Alloc_map cross-func capacity tier silently dropped.
**Fix:** Wire into `_recover_capacity` or remove.

**8.14j** `unguarded_stores.py:95` — `_base_type_name` treats
`base_key.split("/")[0]` as varnode id, falls back to first highvar match.
Multiple varnodes share highvar with different types — dict-order dependent.
**Fix:** Resolve base varnode from defmap/def-op, not by name.

---

### 8.15 Risks — CWE-78 / CWE-190

**8.15a** `cmd_injection.py:301` — `z3_status` hardcoded `"sat"` even though
no Z3 proof ran. Downstream verifier treats as Z3-confirmed.
**Fix:** Set status from actual liveness result, or `"unverified"`.

**8.15b** `cmd_injection.py:266` — Stack-buffer writer scan only runs when
`not has_variable`. Any LOAD/CALL in slice suppresses sprintf/snprintf taint
analysis.
**Fix:** Run writer scan whenever command buffer is frame buffer, independent
of `has_variable`.

**8.15c** `cmd_injection.py:98` — Origins accumulated from every prior writer,
but liveness check uses only latest writer. Already-overwritten writers appear
as origins of live chain.
**Fix:** Keep origins only from writers after last full overwrite.

**8.15d** `cmd_injection.py:221` — `storage.kind` values `unassigned` and
`compound` dropped. Command arg fed only by such varnodes silently skipped.
**Fix:** Classify any non-constant, non-frame varnode as param origin.

**8.15e** `cmd_injection.py:24` — Exec-family entries map arg 0 only. Injection
via `execlp("sh","sh","-c",cmd)` in later argv entries missed.
**Fix:** Add argv-position checks or document as known gap.

**8.15f** `cmd_injection.py:28` — `dlopen` arg 0 is a library path, not a shell
command. CWE-78 wrong class.
**Fix:** Remove or route to separate rule.

**8.15g** `chain_liveness.py:22` — Buffer-overwriter set omits
`read`/`recv`/`fread`/`fgets`/`strcat`-family. Real overwrites not counted
as kills, chain stays "live" (FP).
**Fix:** Add with same exact/variable-length split.

---

### 8.16 Risks — Detector / Verifier / SARIF

**8.16a** `detector.py:90` — `alloc_line` from `allocs[0]`, not from allocation
that `recover_capacity` linked to sink. Reported alloc line wrong.
**Fix:** Take line from linked alloc.

**8.16b** `detector.py:126` — Function-level candidates get
`path_verified=True` with no `verify_path` call. No `allocation_estimated` or
`sink_type` set.
**Fix:** Set `path_verified` only after actual verify. Set same fields as sink
loop.

**8.16c** `detector.py:184` — Dedup key omits sink address, callee, and
checker/model. Two distinct sinks with equal `alloc_size`/`guard_const`
collapse. First one wins.
**Fix:** Add `sink_addr` and `z3.model` to key.

**8.16d** `detector.py:229` — Broad `except Exception` logs at WARNING with no
traceback (L233). Drops every candidate for whole function including
function-level candidates already appended. One failure discards all.
**Fix:** `log.warning(..., exc_info=True)`. Isolate each checker in own try.

**8.16e** `verifier.py:25` — `not_applicable` turned into `status="sat"` with
fabricated witness `capacity+1`. Any checker returning `not_applicable` for
non-unguarded reason gets false confirmation.
**Fix:** Restrict to `guard_type == "unguarded"`. Emit no witness value.

**8.16f** `verifier.py:94` — `status=="sat"` with `witness is None` and
unrecognized `guard_type` falls through to generic branch, labeled `unsat`.
Label is false for proven-sat candidate.
**Fix:** Explicit branch for sat-without-witness.

**8.16g** `sarif.py:174` — Unguarded-copy message says "length N bytes passes
guard", but no guard exists.
**Fix:** Branch on `z3.model == "unguarded_copy"`, state no bounds check.

**8.16h** `sarif.py:199` — `path_verified` not in `_PROPERTY_KEYS`. Timeout
findings (pv None) emitted at level `error`, indistinguishable from verified.
`guard_type` also missing.
**Fix:** Add both to `_PROPERTY_KEYS`.

**8.16i** `sarif.py:252` — `artifactLocation.uri` set to raw filesystem path.
SARIF expects URI reference. Spaces, `#`, `%` break consumers.
**Fix:** `Path(p).as_uri()`, or path relative to run root.

**8.16j** `confidence.py:18` — `rank()` returns 0 for unknown levels.
`at_least(items, "hihg")` (typo) returns everything.
**Fix:** Raise `ValueError` on unknown `min_level` in `at_least`.

---

### 8.17 Risks — Noreturn / Enrichment

**8.17a** `noreturn.py:55` — Exact-name match, no normalization. Missing:
`__GI_exit`, `__libc_fatal`, `__chk_fail`, `__fortify_fail`, `do_exit`,
`make_task_dead`, `pthread_exit`, `_Unwind_Resume`. Missed noreturn leaves
phantom fall-through, guards stop dominating, FP rises.
**Fix:** Add these or normalize `__GI_`/`__libc_`/`@plt` prefixes.

**8.17b** `noreturn.py:35` — Generic names (`err`, `errx`, `verr`, `panic`,
`BUG`) pruned by name alone. Target-defined function that returns prunes real
paths. Grants dominance, causes FN.
**Fix:** Only prune when callee is external import (no body in binary).

**8.17c** `finding_tier.py:29` — `classify_tier` never reads `z3_status` or
`path_verified`. Z3 timeout candidate gets confirmed tier.
**Fix:** Gate `confirmed-*` on `z3_status`.

**8.17d** `call_chain.py:50` — Greedy walk takes first unvisited caller,
truncates silently at `max_depth`. Output can end at internal function,
presented as entry path.
**Fix:** Stop only at roots, add `truncated`/`reached_entry` flags.

**8.17e** `jni.py:74` — `cand["function"]` raises KeyError, aborts enrichment
for batch.
**Fix:** `.get("function", "")`.

---

### 8.18 Risks — CLI

**8.18a** `scan.py:130` — `--gdt` validated at L118 but silently ignored when
target is directory (L130-131 skip decompilation).
**Fix:** `log.error` and `Exit(1)` when `gdt and target.is_dir()`.

**8.18b** `scan.py:161` — Partial failures only warned. `n_funcs > 0` continues
and exits 0 with incomplete results.
**Fix:** Add `--strict` flag or exit non-zero when `failures` non-empty.

**8.18c** `scan.py:167` — Zero-function abort only fires when `failures`
non-empty. Empty target dir exits 0 and writes empty results.
**Fix:** Check `n_funcs == 0` unconditionally.

**8.18d** `scan.py:179` — `c["gap"]` hard index. Candidate without `gap`
raises KeyError after detection, before results written, losing run.
**Fix:** `c.get("gap", 0)` and `c.get("guard_hex")`.

**8.18e** `scan.py:208` — `json.dump` without `default=str`. Non-serializable
value raises TypeError mid-write, leaves truncated files.
**Fix:** Add `default=str`, write to temp, `os.replace`.

**8.18f** `scan.py:217` — Directory target cache key is `target.name`. Two dirs
with same basename overwrite each other's results.
**Fix:** Key on hash of resolved absolute path or directory contents.

**8.18g** `cache_cmd.py:25` — `cache list` counts `results/` as decomp entry.
**Fix:** Skip `results` explicitly.

**8.18h** `cache_cmd.py:89` — `json.load(manifest)` unguarded for corrupt JSON.
**Fix:** Catch `json.JSONDecodeError`/`OSError`.

**8.18i** `results_cmd.py:85` — `results show -o` to entry dir raises
`SameFileError`.
**Fix:** Skip when resolved paths equal.

**8.18j** `results_cmd.py:92` — `-f json`/`-f sarif` ignore `--confidence`
filter.
**Fix:** Apply `_filter_confidence` before format branches.

---

### 8.19 Risks — Cache / Results

**8.19a** `cache.py:95` — Cache key omits ghidra-decomp version and
`--pcode/--alloc-map/--struct-map` flags. Old cache without `alloc_map.json`
or `struct_map.json` reused. `load_field_caps`/`StructMap.load` return empty
data silently.
**Fix:** Record decomp version and flag set in manifest. Require both JSON
sidecars on hit.

**8.19b** `cache.py:102` — GDT keyed by resolved path only. Editing gdt in
place reuses stale decomp.
**Fix:** Store sha256 of gdt contents in manifest.

**8.19c** `cache.py:150` — `subprocess.run` has no `timeout`. Runs while
holding per-hash flock. Hung ghidra blocks all subsequent runs indefinitely.
**Fix:** Pass `timeout=`. Kill on expiry.

**8.19d** `cache.py:165` — `rmtree(final_dir)` + `os.replace` under lock, but
read side takes no lock. Concurrent `--force-decomp` can delete pcode mid-
detect.
**Fix:** Rename old dir aside atomically, then remove. Readers hold shared lock.

**8.19e** `results_cache.py:27` — No temp file, no `os.replace`, no lock.
Interrupted write leaves truncated/mismatched files.
**Fix:** Write to tmp, `os.replace`.

**8.19f** `results_cache.py:41` — `str(binary_path)` then `.name` on result.
AttributeError for str input.
**Fix:** `Path(binary_path)` at top.

**8.19g** `results_cache.py:59` — Catches `JSONDecodeError`/`OSError` but not
`UnicodeDecodeError`. Corrupted file aborts `list_results`.
**Fix:** Catch `ValueError` (covers both).

---

### 8.20 Risks — Sinks / Dataflow

**8.20a** `sinks.py:31` — Kernel copy variants missing: `__copy_from_user`,
`__copy_to_user`, `_copy_to_user`. Inline-helper kernel drivers call these.
**Fix:** Add with same indices.

**8.20b** `sinks.py:37` — `strncat` bound is `n`, but real write extent is
`strlen(dst)+n+1`. Existing dst content ignored, capacity check under-reports.
**Fix:** Mark strncat so checker adds dst-length term, or document.

**8.20c** `sinks.py:83` — Fortified `__*_chk` variants absent
(`__memcpy_chk`, `__memmove_chk`, `__strncpy_chk`, `__strncat_chk`,
`__snprintf_chk`, `__read_chk`, `__fgets_chk`). `-D_FORTIFY_SOURCE` builds
emit these, sinks silently skipped.
**Fix:** Add with correct arg indices per glibc prototypes.

**8.20d** `sinks.py:180` — Sinks with constant length operand
(`memcpy(dst, src, 64)`) dropped because `arg.get("vn")` is None. Constant-
length overflow into smaller buffer never reported here.
**Fix:** Record sink with `length_vn=None` and `length_const` field, or
confirm store-extent covers it.

**8.20e** `dataflow.py:46` — Cap check runs before pop. `SliceTooLarge` raises
when slice holds exactly `max_ops` and stack has seen entries. Complete slice
becomes analysis failure.
**Fix:** Check cap only when adding new vn (after `if vn in vns: continue`).

**8.20f** `pointers.py:60` — Varnodes with no highvar resolve to key
`"None/<desc>"`. Two distinct unnamed varnodes with same storage description
compare equal. Cross-object false linking.
**Fix:** Return `(None, 0)` when highvar is None, or include vn id in key.

---

### 8.21 Risks — Checkers Registry

**8.21a** `checkers/__init__.py:52` — `require_sink_fields` doesn't validate
`sink`, `sink_block`, `cap_conf`, `cap_source`. Missing fields cause
AttributeError/TypeError instead of ValueError.
**Fix:** Add to check.

**8.21b** `checkers/__init__.py:34` — `solver_found_upper_bound` is shared
mutable state written by GuardCapacityMismatchChecker, read by
UnguardedCopyChecker. Correctness depends on checker ordering and leaks across
sinks if ctx reused.
**Fix:** Return bound flag explicitly from sink loop.

---

### 8.22 Questions Needing Intent Clarification (19 total)

| # | Location | Question |
|---|----------|----------|
| Q1 | `sinks.py:176` | Are None-spec sinks (strcpy, sprintf, gets) intentionally dropped? Code and docstring disagree. |
| Q2 | `sinks.py:180` | Constant-length sinks dropped (vn=None). Covered by store-extent? |
| Q3 | `int_overflow.py:80` | Both-variable ADD never checked. Intentional? |
| Q4 | `int_overflow.py:130` | `calloc(var, var)` skipped. Classic CWE-190 sink. Intentional gap? |
| Q5 | `int_overflow_prove.py:77` | Both-variable proof forces both > 256. Why this floor? |
| Q6 | `store_extent.py:158` | Is `succ[1]` the CBRANCH-taken edge? If not, every polarity inverted. |
| Q7 | `unguarded_stores.py:274` | `width_bits` hardcoded 64 on 32-bit targets. Does downstream consume? |
| Q8 | `struct_map.py:111` | `accessed_offsets & field_offsets` requires set. Confirm caller passes set. |
| Q9 | `callers.py:51` | Pcode filename without underscore after address: `split("_")[0]` yields whole name. |
| Q10 | `finding_tier.py:30` | `guard_type` literals must match checker emit values. Not verified. |
| Q11 | `jni.py:54` | `has_jni_env_calls` has no caller. Wired somewhere? |
| Q12 | `scan.py:140` | `--force-decomp` bypasses `ensure_decomp`. Takes per-hash lock? |
| Q13 | `scan.py:197` | `z["gap"]` hard-indexed for cmd_injection candidates. Do they carry `gap`? |
| Q14 | `results_cache.py:18` | `get_results_dir` no validation on `file_hash`. Path traversal via `../`? |
| Q15 | `checkers/guard_capacity_mismatch.py:65` | `dom.dominates(true_block, sink_block)` — is Dominators.dominates reflexive? If not, sink on branch arm missed. |
| Q16 | `path_verify.py:183` | No `length_multiplier` input. Product sink count vs unscaled capacity — real overflow dropped? |
| Q17 | `path_verify.py:140` | Guard linking rule inconsistent (slice intersection vs direct membership). |
| Q18 | `capacity.py:180` | `resolve_pointer` offset coordinate system vs `storage.stack_offset`. Same frame reference? |
| Q19 | `capacity.py:352` | `resolve_variable_cap` returns floor, not exact size. Floor passed as capacity? |

---

### 8.23 Dead Code / Nits (19 total)

| Location | Issue |
|----------|-------|
| `model.py:79` | `SCHEMA_VERSION = 7` unused. |
| `model.py:68` | `Func.rodata` populated but never read. |
| `model.py:148-150` | `Func.highvar` method has no callers. |
| `cfg.py:26` | `min(func.blocks_by_id)` fallback unreachable in production. |
| `solver.py:33` | `_TRANSPARENT` duplicated from `bounds.py:19`. Drift risk. |
| `solver.py:37` | `_BOUND_ARITH` unused in this file. |
| `solver.py:139` | `_bound_operand_const` pure alias. Remove. |
| `solver.py:239` | `if max_len is None` dead. `as_long()` never returns None. |
| `solver.py:244` | `inclusive = max_len == bound_val` is value equality, not op check. |
| `path_verify.py:36` | Mutable module-global `_sym_id`. Not thread-safe. |
| `path_verify.py:155` | Duplicate `backward_slice(func, cond_vn)`, already at L139. |
| `path_verify.py:19` | Imports private names from solver.py. Make public or move. |
| `path_verify.py:119` | Perf: noreturn_blocks, Dominators, full ops scan rebuilt per candidate. |
| `helpers.py:34` | Cache key `str` vs `tuple(start)`. Returned set is cached object — `|=` corrupts cache. Return `frozenset`. |
| `helpers.py:47` | Three different `_addr_int` implementations, two behaviors. Use one. |
| `checkers/__init__.py:125` | Dict comprehension silently overwrites duplicate checker name. |
| `checkers/cmd_injection.py:17` | Wrapper omits `dom=ctx.dom`. Rebuilds own dominators. |
| `checkers/guard_capacity_mismatch.py:11` | Duplicate `_addr_int`. |
| `checkers/unguarded.py:31` | Duplicate `_addr_int` with different failure behavior. |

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

### Session 22 — CALLOTHER handler + MIPS locals + field capacity (16 → 0 e2e failures)

**Completed (16 e2e failures fixed, zero regressions):**
- **CALLOTHER write handler (8 failures fixed).** `_collect_writes` now parses
  CALLOTHER ops with 4 inputs and userop ID in Ghidra's user-defined range
  (≥0x10000000) as writes. GCC -O0 emits `builtin_strncpy`/`builtin_memcpy`
  as CALLOTHER instead of STORE; these were invisible to the detector.
- **Expanded write groups.** `write_groups` calculation covers full write span
  (`range(off//4, (off+sz-1)//4+1)`) so consolidated CALLOTHER writes count
  correctly for the guard_reaches_writes gate.
- **Struct-gated field gap.** `field_gap_at_offset` capacity override now gated
  on varnode having a known struct type, preventing false capacity inflation
  on `char *` buffers.
- **MIPS locals type dispatch (8 failures fixed).** `_ARCH_PARAM_REGISTERS`
  dict maps MIPS param registers (a0-a7) to local index. `varnode_base_type`
  checks arch family, reads DWARF types from `func.locals` on MIPS (where
  Ghidra doesn't propagate types to register varnodes), falls back to
  varnodes otherwise.
- **PowerPC `_r1` (1 failure fixed).** Added `_r1` to `_SP_REGISTERS` for
  Ghidra's PowerPC stack pointer naming.
- **Field-level struct suppression.** `_struct_contains_extent` checks field
  capacity for call writes (memcpy), preventing false suppression when write
  exceeds field but fits within struct. Handles ghidra-decomp 1.9.1
  `.conflict` type variants.
- **Docker build.** e2e image now copies ghidra-decomp from `~/tools/` at
  build time via `additional_contexts` instead of pip from GitHub.

**Test status:** 854 unit, 0 e2e failed (was 16), 1577 e2e passed, 263 skipped,
16 CVE PASS. Lint clean. Zero regressions.

**Files modified:**
- `src/binprobe/pcode/solving/store_extent.py` (CALLOTHER handler, write
  groups, field capacity check, struct-gated field gap)
- `src/binprobe/pcode/analysis/struct_fields.py` (_ARCH_PARAM_REGISTERS,
  _locals_param_type, varnode_base_type dispatch, varnode_struct_capacity
  refactored to reuse varnode_base_type)
- `src/binprobe/pcode/analysis/capacity.py` (_r1 in _SP_REGISTERS)
- `tests/Dockerfile.e2e` (ghidra-decomp from local sources)
- `tests/docker-compose.e2e.yml` (additional_contexts for ghidra-decomp)

### Session 21 — guard_reaches_writes + varnode type lookup (48 → 17 e2e failures)

**Completed (31 e2e failures fixed):**
- **Aligned write group discriminator (12 failures fixed).** Replaced
  `guard_reaches_writes` gate with aligned write group check. ≥3 aligned
  groups (off//4) = copy pattern → skip guard_reaches_writes. <3 = isolated
  field stores → keep check. Immune to Ghidra byte decomposition.
- **varnode_base_type (8 failures fixed).** New helper extracts struct type
  from varnode annotation, used in `_struct_contains_extent` and struct_map
  OOB path instead of unreliable `infer_type` offset matching.
- **Test expectation fixes (2).** `_cap32` → `_cap16` (guard min=16, not 32),
  `_cap256` → `_cap64` (struct size=64, not write offset 256).
- **Docker ghidra-decomp install from GitHub main** (later changed to local).
- **ghidra-decomp handoffs created:** HANDOFF-CALLOTHER.md (CALLOTHER
  builtin_strncpy), HANDOFF-VARNODE-TYPES.md (MIPS varnode type gap).

**Remaining 17 e2e failures:** 8 CALLOTHER, 8 MIPS varnode type, 1 PowerPC.
All fixed in session 22.

### Session 20 — INT_SUB + PTRSUB sign + struct_map type fix (48 → 29 e2e failures)

**Completed (19 e2e failures fixed, zero regressions):**
- **E2E-1 fixed (11 failures).** INT_SUB added to `_ARITH_OPS` in int_overflow
  checker. Ghidra normalizes `x + 0xFFFFF000` to `INT_SUB(x, 4096)`;
  `_extract_operands` converts to equivalent INT_ADD.
- **E2E-2 partially fixed (8 of 12 failures).** `varnode_struct_capacity` now
  uses full Ghidra type name (keeps `.conflict` suffix). `big_ctx.conflict`
  (64-byte header) is distinct from `big_ctx` (256-byte prefix). 4 remaining
  arches lack varnode type annotation.
- **PTRSUB sign fixed.** Moved PTRSUB from `_SUB` to `_ADD` in `resolve_pointer`.
  PTRSUB in Ghidra high pcode = positive struct member offset. Removed
  compensating `abs()` in struct_fields, store_extent, unguarded_stores.
- **Sign-extension.** `_sign_extend_const` in `pointers.py`. 8.1a fixed in
  `callers.py`: unsigned 32-bit stack offsets sign-extended.
- **New utilities:** `field_gap_at_offset`, `varnode_struct_capacity` in
  `struct_fields.py`. Store_extent uses both for capacity recovery.
- **Cleanup:** handoff/feedback files removed — ROADMAP covers everything.

**Remaining 29 e2e failures (4 unique cases):**
- `pos_store_extent_store_group_cap32` (12): GCC `-O0` emits `CALLOTHER` (SSE
  intrinsics / builtin_strncpy), not STORE ops. `_collect_writes` doesn't handle
  CALLOTHER. Zero writes collected.
- `pos_store_extent_beyond_struct_cap256` (12): Same CALLOTHER root cause.
- `pos_store_extent_memcpy_sink_cap64` (4): Varnode lacks type annotation on
  mips/aarch64/i686/mipsel-O3. Struct_map capacity lookup returns None.
- `pos_store_extent_same_param_cap64` (1): PowerPC-specific capacity recovery.

**Root cause analysis (from pcode investigation):**
- E2E-3/4 (24 failures) are NOT cross-pointer issues as initially diagnosed.
  The problem is `CALLOTHER` — Ghidra lifts GCC vectorized stores as opaque
  intrinsics. The store_extent checker only handles STORE and CALL ops.
  Fix options: (a) handle CALLOTHER write intrinsics in `_collect_writes`,
  (b) compile test cases at `-O1` instead of `-O0` to avoid vectorization.
- Dominance fallback attempted and reverted — fires on all code inside `if`
  blocks, too broad. Write-span gating (not count) would be the right
  discriminator if dominance is revisited.

**Test status:** 854 unit, 29 e2e failed (was 48), 1548 e2e passed (was 1529),
263 skipped, 17 CVE PASS. Lint/format/mypy clean. Zero regressions.

**Files modified:**
- `src/binprobe/pcode/solving/int_overflow.py` (INT_SUB)
- `src/binprobe/pcode/solving/store_extent.py` (field_gap, struct_map capacity)
- `src/binprobe/pcode/solving/unguarded_stores.py` (abs() removed — PTRSUB)
- `src/binprobe/pcode/analysis/pointers.py` (PTRSUB→_ADD, sign-extend)
- `src/binprobe/pcode/analysis/struct_fields.py` (field_gap_at_offset,
  varnode_struct_capacity, .conflict suffix kept)
- `src/binprobe/pcode/analysis/callers.py` (8.1a sign-extend)
- `src/binprobe/pcode/analysis/capacity.py` (remove redundant sign-extend)
- `tests/unit/pcode/test_pcode_model.py` (PTRSUB test: -32 → +32)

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

**Test status:** 618 unit, all pass. 15 CVEs: 17 PASS + 1 skipped.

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
