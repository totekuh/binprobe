# Session 19 Handoff — Phase 8 Audit Bug Fixes + E2E Gap Analysis

## What Was Done

### Phase 8 audit bug fixes (17 of 33 bugs)
- 8.1c: caller_types single-pointer gate + prefix stripping (23 tests)
- 8.1d: skip high-bit INT_ADD constants / small-negative filter
- 8.3c: path_verify Z3 unknown = conservative keep (5 tests)
- 8.3d: SliceTooLarge returns None sentinel, 7 caller sites (10 tests)
- 8.4a: chain_liveness unresolvable dest returns None (4 tests)
- 8.4c: chain_liveness negative offset skip (4 tests)
- 8.4d: only exact-length writers kill chain (5 tests)
- 8.5a-c: int_overflow safe_max off-by-one + both-var guard (6 tests)
- 8.6c: guard large shift count (5 tests)
- 8.7a: skip kmem_cache_alloc variants, spec trace (10 tests)
- 8.7b: SKIP_ALLOCATORS in out-param fallback (7 tests)
- 8.8a: resolve_pointer follows all phi arms + cycle detection (11 tests)
- 8.8e: alloc_map INT_SUB fold c1-c2 (5 tests)
- 8.8f: progress to stderr for --sarif/--json-output (10 tests)
- 8.8g: cache clear SHA-256 filter (4 tests)
- 8.8h: results show cmd-injection/int-overflow display (8 tests)
- finding_tier: Confidence enum, removed dead fallback

### E2E detection improvements (88 → 48 failures)
- int_overflow: small-negative filter (> full-256) replaces high-bit gate
- int_overflow: both-variable INT_ADD Z3 wrap proof
- store_extent: guard_reaches_writes unconditional for non-copy
- store_extent: Z3 maximize fallback for ceiling guards
- param_guards: stack-passed params for i686
- e2e: pos_fgets_cap16 int→unsigned int (genuine test bug)

### E2E gap analysis (48 remaining failures root-caused)
- E2E-1: INT_SUB not in _ARITH_OPS (Ghidra normalizes x+0xFFFFF000 to INT_SUB)
- E2E-2: store_extent alloc_size=guard_min not buffer capacity
- E2E-3: cross-pointer dominance (guard controls branch, not write dest)
- E2E-4: struct_map fallback when cross-pointer suppressed
- E2E-5: PowerPC unsigned stack offset (Phase 8 bug 8.1a)

### Commits
- `2cd8358` feat: fix 17 Phase 8 audit bugs + 128 new unit tests
- `820b366` fix: 6 code fixes for pre-existing e2e failures + detection improvements
- `84bd819` docs: add e2e gap analysis for 48 remaining failures

## What's Blocked / Unfinished

### 16 Phase 8 bugs remaining
- Sign/unsigned: 8.1a, 8.1b, 8.1e-f (abs() across 4 files)
- backward_slice over-reach: 8.2a, 8.2b, 8.2c (capacity.py)
- Condition tree drops: 8.3a, 8.3b (Z3 encoding)
- Solver encoding: 8.6a, 8.6b
- Other: 8.4b, 8.8b, 8.8c, 8.8d

### 48 e2e failures (5 unique, all root-caused in ROADMAP 8.9a-pre)
- INT_SUB support (~30 min)
- struct_field_capacity for store_extent alloc_size (~2 hrs)
- Cross-pointer dominance fallback (~30 min)
- struct_map OOB detection fallback (~30 min)
- PowerPC sign-extension (~30 min)

## Next Steps (priority order)
1. Fix E2E-1 (INT_SUB in int_overflow) — quickest win, 11 failures
2. Fix E2E-3 (cross-pointer dominance) — 12 failures, 15 lines
3. Fix E2E-5 (PowerPC sign-extend) — 1 failure, same as 8.1a
4. Fix E2E-4 (struct_map fallback) — 12 failures, 30 lines
5. Fix E2E-2 (buffer capacity vs guard_min) — 12 failures, 2 hours
6. Phase 8 sign/unsigned cluster (8.1a/b/e/f) — biggest remaining FP/FN impact

## Gotchas
- E2E tests take ~4 min with warm pcode cache, ~11 min cold
- Do NOT modify e2e test expectations to make suite green (user feedback)
- The both-variable INT_ADD code was added but Ghidra normalizes the
  specific test case to INT_SUB, so INT_ADD path untested in e2e
- Agent 8.5c fix (and→or for MULT guard) was accidentally reverted by
  the both-variable ADD agent — caught and fixed manually
- The int_overflow.py high-bit filter has been through 3 iterations
  this session; current version uses small-negative threshold (> full-256)

## Key Files Modified
- `src/binprobe/pcode/solving/int_overflow.py` (safe_max, high-bit, shift, both-var ADD)
- `src/binprobe/pcode/solving/int_overflow_prove.py` (safe_max, both-var ADD)
- `src/binprobe/pcode/solving/store_extent.py` (guard_reaches_writes, ceiling Z3)
- `src/binprobe/pcode/solving/param_guards.py` (stack params, None handling)
- `src/binprobe/pcode/solving/chain_liveness.py` (false kill, negative offset, exact-length)
- `src/binprobe/pcode/solving/path_verify.py` (Z3 unknown)
- `src/binprobe/pcode/solving/helpers.py` (SliceTooLarge sentinel)
- `src/binprobe/pcode/analysis/pointers.py` (phi all arms + visited set)
- `src/binprobe/pcode/analysis/caller_types.py` (single-pointer gate)
- `src/binprobe/pcode/analysis/allocs.py` (SKIP_ALLOCATORS, kmem_cache)
- `src/binprobe/pcode/analysis/alloc_map.py` (INT_SUB fold)
- `src/binprobe/pcode/analysis/finding_tier.py` (Confidence enum)
- `src/binprobe/pcode/detector.py` (SliceTooLarge handling)
- `src/binprobe/pcode/checkers/unguarded.py` (None slice suppression)
- `src/binprobe/pcode/checkers/guard_capacity_mismatch.py` (None slice skip)
- `src/binprobe/cli/scan.py` (stderr progress)
- `src/binprobe/cli/cache_cmd.py` (SHA-256 filter)
- `src/binprobe/cli/results_cmd.py` (cmd-injection/int-overflow display)
- 15 new test files, ~133 new unit tests

## Test Status
- Unit: 854 passed, 0 failed (`make test` clean — lint + format + mypy + pytest)
- E2E: 1529 passed, 48 failed, 263 skipped
- CVE: 17 PASS, 1 skipped
- Not pushed to origin
