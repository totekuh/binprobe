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
| 3-tier capacity linking (direct/out-param/field-matched) | BinAbsInspector: alloc-site only. cwe_checker: gave up on wrappers (FIXME). Karonte: none |
| Z3 guard-vs-capacity arithmetic proof with concrete witness | Nobody proves the guard is wrong |
| Signed-guard wrap detection (signed compare + unsigned copy) | Nobody models this |
| Compound guard handling (AND/OR/NEGATE encoded in Z3) | Nobody reasons about compound guards |
| Unguarded-copy detection (slice intersection, no solver needed) | cwe_checker: OOB on access, not specifically unguarded copies |
| Out-param via INDIRECT (cwe_checker tried, hit state explosion) | Nobody else has this |
| Field-matched capacity linking (order-independent) | Unique |
| 33 kernel allocators (kmalloc, devm_*, skb, vmalloc families) | Nobody tracks kernel allocators |
| Kernel-specific sinks (copy_from_user, copy_to_user, strscpy) | Nobody tracks these |
| SARIF 2.1.0 output | Nobody else has SARIF |
| Confidence scoring (high/low) | Nobody else has confidence levels |
| Standalone CLI on stripped .ko, no Ghidra GUI | BinAbsInspector/GhiHorn: Ghidra plugins only |

### Their advantages (gaps to close)

| Capability | Best competitor | Our gap |
|---|---|---|
| Multi-CWE coverage | cwe_checker: ~15 CWEs | CWE-787 only |
| Multi-arch testing | cwe_checker: 12 arch x 2 compilers | 2 arch x 1 compiler |
| Multi-binary analysis | Karonte: cross-binary taint via border-binary + BDG | Single binary only |
| Forward whole-program analysis | BinAbsInspector: checks every LOAD/STORE | Named copy sinks only (misses `buf[i] = x`) |
| Interprocedural dataflow | cwe_checker: forward+backward fixpoint | Stop at CALL in backward_slice |
| Loop-based overflow detection | BOIL (research) | Deferred |
| Read-OOB sinks | cwe_checker: memcmp, strncmp, strncasecmp | Not tracked (different bug class) |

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

## Phase 1: Critical Test Gaps

Highest risk — could miss real bugs or report false positives.

### 1.1 Unguarded-copy verifier path
- `verifier._z3_result` with `status=="not_applicable"` has no unit test
- Witness formatting for unguarded copies untested
- **Files:** `tests/unit/verifier/test_verifier.py`

### 1.2 Product sink multiplier in solver
- `length_multiplier > 1` path in `SolverGuardChecker.check()` only validated by e2e
- Unit test needed: `SinkContext(length_multiplier=4, ...)` with guard that overflows only
  when multiplied
- **Files:** `tests/unit/solving/test_solver.py`

### 1.3 Checker ordering (first-wins)
- `run_checkers([SolverGuardChecker(), UnguardedCopyChecker()], ctx)` must return solver
  results when both could fire — no unit test verifies this
- Reordering bug would cause double-reporting or misclassification
- **Files:** `tests/unit/pcode/test_pcode_detect.py`

### 1.4 `results_cache.py` — entirely untested
- `write_results`, `read_manifest`, `read_verified`, `list_results` — zero tests
- Silent data corruption in cached results undetectable
- **Files:** new `tests/unit/cli/test_results_cache.py`

### 1.5 `_dedup_sort` — never directly tested
- Could silently drop valid findings or keep duplicates
- Needs tests: identical candidates deduped, different candidates kept, sort order
  (high-confidence first, then by gap)
- **Files:** `tests/unit/pcode/test_pcode_detect.py`

---

## Phase 2: SARIF + Output Improvements

Quick competitive wins. ~2 hours total.

### 2.1 Split unguarded-copy into own SARIF rule
- Both bug classes share `guard-capacity-mismatch` rule ID
- SARIF consumers (GitHub code scanning, DefectDojo) can't distinguish them
- Route on `z3_status == "not_applicable"`
- **Files:** `src/binprobe/sarif.py`

### 2.2 Add CWE IDs to SARIF output
- Add `relationships` to rules: CWE-787 (wrong bound), CWE-120 (unguarded)
- Add `taxonomies` entry for CWE
- Interoperable with security dashboards; nobody else has this
- **Files:** `src/binprobe/sarif.py`

### 2.3 Dedup logging
- Log dropped duplicates at DEBUG level (cwe_checker does this; we silently drop)
- **Files:** `src/binprobe/pcode/detector.py`

---

## Phase 3: Solver Edge Cases

Subtle correctness bugs in Z3 guard reasoning.

### 3.1 64-bit bitvector tests
- All solver tests use 32-bit width; 64-bit kernels produce 64-bit compares
- **Files:** `tests/unit/solving/test_solver.py`

### 3.2 Nested compound guards
- `AND(OR(a, b), c)` and `OR(AND(a, b), c)` — never tested
- Z3 encodes these recursively; need to confirm correct behavior
- **Files:** `tests/unit/solving/test_solver.py`

### 3.3 Multiple compares in same branch
- Solver iterates `compare_list` and picks best; never tested with 2+ compares
- **Files:** `tests/unit/solving/test_solver.py`

### 3.4 Bound arithmetic beyond INT_ADD
- `_BOUND_ARITH` accepts INT_MULT/INT_LEFT/INT_RIGHT but only INT_ADD tested
- **Files:** `tests/unit/solving/test_solver.py`

### 3.5 Signed exact-fit
- `INT_SLESSEQUAL(len, capacity)` where signed max == capacity
- Should be unsat for unsigned portion but sat for signed-wrap portion
- **Files:** `tests/unit/solving/test_solver.py`

---

## Phase 4: E2e Coverage Expansion

False-positive resistance and missing positive patterns.

### 4.1 Missing e2e negatives
- Correct signed guard (`neg_signed_guard_*`)
- Correct compound AND guard (both conditions correctly bound)
- Correct `copy_to_user` (reversed-dest sink)
- `devm_kcalloc` exact fit
- `strscpy`/`strlcpy` with correct guard
- NUL-terminated sinks explicit negative (strcpy, sprintf not flagged)
- **Files:** `tests/e2e/cases/negatives/negatives.c`

### 4.2 Stack buffer overflow positive
- Stack capacity recovery never confirmed working e2e for a true positive
- Need `pos_stack_overflow_cap<N>` case
- **Files:** `tests/e2e/cases/guards/guard_basic.c` or new `stack/` category

### 4.3 Missing sink-specific positives
- `memset` as sole sink (always secondary in current tests)
- `strlcpy`/`strlcat` as sole sink
- `pread64` (in SINK_SPECS, no e2e case)
- **Files:** `tests/e2e/cases/sinks/`

### 4.4 Missing structural patterns
- Multiple sinks in one function (real drivers have several per function)
- Multiple allocations with different sizes (detector must pick correct one)
- Nested control flow (guard inside loop body or inner if-else)
- **Files:** various under `tests/e2e/cases/`

### 4.5 Multi-compiler e2e (gcc + clang)
- Clang produces different pcode shapes (branch folding, phi-node patterns)
- cwe_checker tests 12 arch x 2 compilers; we do 2 arch x 1 compiler
- May need ARCH_SKIP entries for clang initially — finding those is the point
- **Files:** `tests/e2e/build.sh`, `tests/docker-compose.e2e.yml`, `tests/Dockerfile.e2e`

### 4.6 Multi-arch expansion
- cwe_checker proves same test on 12 architectures; we have MIPS + ARM
- Next targets: x86, x86_64, ARM64, PowerPC (most common firmware/kernel targets)
- Pcode is arch-agnostic in theory; e2e validates in practice
- **Files:** `tests/e2e/build.sh`, `tests/e2e/test_e2e.py`

---

## Phase 5: Untested Modules + Failure Paths

### 5.1 CLI subcommands
- `cli/cache_cmd.py` — `list`, `clear`, `info`: zero tests
- `cli/results_cmd.py` — `list`, `show`, `clear`, `_filter_confidence`: zero tests
- **Files:** new `tests/unit/cli/test_cache_cmd.py`, `tests/unit/cli/test_results_cmd.py`

### 5.2 Failure paths
- `detect()` with empty directory (0 pcode files)
- `detect()` with all files failing (should return failures, 0 candidates)
- Corrupt/truncated JSON in `Func.load`
- Corrupt cache manifest (`_read_manifest` catches JSONDecodeError, never tested)
- Empty blocks list in `Func.from_dict`
- `SliceTooLarge` captured inside `_detect_file`
- **Files:** various test files

### 5.3 Underexercised functions
- `resolve_pointer` — depth limit (>64), SUB path, LOAD/CALL opaque return
- `_stack_capacity` — array locals (`elem_size * count` path)
- `_entry_block` — fallback paths (no-pred, lowest-id)
- `backward_slice` — MULTIEQUAL phi-node cycle
- `shared_varnodes` — never directly tested
- `confidence.py` — no direct unit tests
- **Files:** `tests/unit/pcode/test_pcode_model.py`, `tests/unit/pcode/test_pcode_capacity.py`

---

## Phase 6: New Detection Features

Each is 1+ day effort. Ordered by value/effort ratio.

### 6.1 CWE-190 checker (integer overflow)
- Z3 proves `count * elem_size` wraps past allocation
- Same bitvector arithmetic, new `Checker` subclass under `pcode/solving/`
- cwe_checker's CWE-190 would benefit from Z3 — natural fit for us
- Effort: ~2 days

### 6.2 Limited interprocedural backward slice
- Follow CALL return values one level deep when callee is small leaf with constant return
- Catches guard constants from helper functions (`bound = get_max_size()`)
- Currently we stop at CALL; Ghidra often inlines simple returns but not always
  (non-inlined helpers, wrapper functions computing bounds from config)
- cwe_checker: full interprocedural fixpoint. BinAbsInspector: k-CFA context sensitivity.
  Karonte: depth-limited call following. All heavier than what we need.
- Effort: ~2 days

### 6.3 Multi-level pointer resolution
- Extend `resolve_pointer` to follow through one additional LOAD for nested structs
  (`s->inner->buf`)
- Inspired by cwe_checker's recursive `AbstractMemoryLocation` which models chained
  dereferences (`reg -> offset -> ptr -> offset -> value`)
- Most kernel driver patterns are single-level, but multi-level does appear
- Effort: ~1 day

### 6.4 CWE-789 checker (excessive allocation)
- Same capacity reasoning, inverse direction: `malloc(user_input)` with no upper bound
- cwe_checker's CWE-789 would benefit from Z3 — another natural fit
- Effort: ~2 days

### 6.5 Read-OOB sinks
- `memcmp`, `strncmp`, `strncasecmp` — cwe_checker tracks these
- Different bug class (read OOB, not write OOB) but same sink-anchored machinery
- Needs `SINK_DEST` awareness: the read source, not the destination
- Effort: ~1 day

### 6.6 Forward indexing analysis
- BinAbsInspector checks every LOAD/STORE in function; we only check named copy sinks
- Misses `buf[i] = x` indexing overflows
- Would require forward analysis pass — significant architecture shift
- Effort: ~1 week

### 6.7 Loop sinks
- `STORE` under CFG back-edge. `loop_header` and `back_edges` already in pcode schema
- BOIL paper argues that treating library calls as sinks misses loop-based copies
- Needs confirmed positive case first. Most copy loops have variable bounds (nothing to flag)
- Effort: ~1 week

### 6.8 CWE-78 checker (command injection)
- cwe_checker does this with backward taint; our sink-anchored + Z3 approach could prove
  unsanitized flow to `system()`, `popen()`, `execve()` etc.
- Effort: ~3 days

### 6.9 CVE ground truth testing
- Nobody in the field tests against known CVEs — first to do it systematically
- Strongest possible validation: does binprobe find real bugs in real binaries?
- Decomp once (slow), cache pcode, run detection repeatedly (fast, seconds)
- Custom e2e fixtures test engine mechanics; CVE rediscovery tests real-world effectiveness
- Effort: ~1 day infrastructure + ongoing per-CVE work

**Candidate CVEs (10 total, source-verified):**

Kernel modules — unguarded copies:

| CVE | Target | Sink | Fix |
|---|---|---|---|
| CVE-2020-12653 | mwifiex `scan.c` `mwifiex_cmd_append_vsie_tlv()` | `memcpy` — no check vs `MWIFIEX_MAX_VSIE_LEN` | `b70261a288ea` |
| CVE-2020-12654 | mwifiex `wmm.c` `mwifiex_ret_wmm_get_status()` | `memcpy` — WMM element length from remote AP, unchecked | `3a9b153c5591` |
| CVE-2020-24490 | Bluetooth `hci_event.c` `store_pending_adv_report()` | copy into 31-byte `last_adv_data`, extended report allows 255 | `a2ec905d1e16` |

IoT/firmware — open source, easy to compile:

| CVE | Target | Sink | Type | Fix |
|---|---|---|---|---|
| CVE-2017-14491 | dnsmasq `rfc1035.c` `add_resource_record()` | `memcpy` in reply builder, no bounds vs buffer limit | Unguarded | `0549c73b7ea6` (v2.78) |
| CVE-2017-14493 | dnsmasq `rfc3315.c` `dhcp6_maybe_relay()` | `memcpy` into 16-byte `mac[DHCP_CHADDR_MAX]` stack buffer from DHCPv6 option length (up to 65533) | Unguarded (stack) | `3d4ff1ba8419` (v2.78) |
| CVE-2026-53921 | odhcpd `dhcpv6-ia.c` `build_ia()` | `memcpy` — guard checks `ia_len` (4 bytes) but writes `ia_len + sizeof(o_status)` (10 bytes) into 512-byte stack buffer | **Wrong bound** | `d329a154` |
| CVE-2015-1863 | wpa_supplicant `p2p.c` `p2p_add_device()` | `os_memcpy(dev->oper_ssid, msg.ssid+2, msg.ssid[1])` — 0-255 into 32-byte heap field, existing check tests content not length | Unguarded | `9ed4eee345f8` |

Userland libraries:

| CVE | Target | Sink | Type | Fix |
|---|---|---|---|---|
| CVE-2022-37434 | zlib `inflate.c` | `zmemcpy` wrong bounds on extra-field | Wrong bound | v1.2.13 |

Stress tests (expect miss — diagnostic value, motivate new features):

| CVE | Target | Challenge |
|---|---|---|
| CVE-2022-25315 | libexpat `storeRawNames()` | Integer overflow in size calc before copy (needs CWE-190) |
| CVE-2023-0179 | netfilter `nft_payload_copy_vlan()` | Arithmetic sign error in computed length, not clean guard mismatch |

**Expected outcomes:** 7 should be caught (all unguarded + wrong-bound), 1 partial
(Bluetooth — length as function arg), 2 expected miss (integer overflow, arithmetic error).

**Golden case:** CVE-2026-53921 (odhcpd) — brand new, CVSS 9.8, textbook wrong-bound guard,
3-line fix. Exact shape binprobe's Z3 solver was built to prove.

**Build approach:** checkout vulnerable version, compile module/binary, decomp with Ghidra,
cache pcode, pin expected findings. Detection runs without Ghidra on cached pcode.
Not every-commit — release gate / weekly.

### 6.10 Multi-binary linking
- Karonte's border-binary concept: identify binaries that parse external input via string
  cross-refs + DBSCAN clustering, link parent/child binaries through shared data keys
  (env vars, files, sockets, IPC)
- Karonte's single-binary analysis is strictly weaker; value is entirely in cross-binary
  taint propagation. Their architectural concept is the right starting point.
- Heavy design work needed
- Effort: weeks

---

## Phase 7: Sink + Allocator Expansion

### 7.1 Add `xmalloc` allocator
- Trivial `ALLOC_SPECS` entry, used by some userspace projects (binutils, git)
- cwe_checker tracks it for CWE-190
- **Files:** `src/binprobe/pcode/analysis/allocs.py`

### 7.2 Add `realpath` and `getwd` sinks
- Last competitive gap from cwe_checker's sink list
- Low real-world value: NUL-terminated (`length_vn=None`), can't trigger guard proof
- Only useful for unguarded-copy checker on these sinks
- **Files:** `src/binprobe/pcode/analysis/sinks.py`

### 7.3 Add `gets` / `gets_s` sinks
- cwe_checker tracks these; `gets` is inherently unsafe (no length arg, `length_vn=None`),
  `gets_s` has a bound (`length_vn=1`)
- Very niche — kernel code doesn't use these
- **Files:** `src/binprobe/pcode/analysis/sinks.py`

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
