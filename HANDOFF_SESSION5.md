# Handoff — Session 5: stability hardening

A three-agent code review of the whole engine found a batch of defects; this session fixed
them under one rule: **either the analysis works correctly or it fails loudly — no silent
fallback that emits a wrong-but-plausible result or hides a failure as a clean scan.** Work
landed in four tiers on branch `feat-stability-hardening` (off `master`). Merge left to the
maintainer.

## What landed

**Tier 1 — false positives (commit `192e1c2`)**
- New `pcode/guards.py`: guard direction + branch polarity. The bound constant is harvested
  only from the operand the length does *not* flow into; the sink-reaching edge is resolved
  from the block's successor ordering (`succ[0]`=false, `succ[1]`=true) plus `BOOL_NEGATE`,
  propagating through AND/OR where provable. A compare fires only when it bounds the length
  from above. Kills the lower-bound (`len >= MIN`) and fabricated-addend false positives, and
  evaluates all compares a branch constrains (keeps the widest admitted max).
- Stack extent applied only when the dest is based on a stack slot
  (`storage.kind == "stack"`) — a param/global buffer no longer borrows an unrelated scratch
  local's size.
- Unknown allocator wrapper sized by its lone plausible constant, but dropped when the copied
  length derives from one of its variable args (flag-as-capacity). Preserves the real
  `RTMP_AllocateFragPacketBuffer(ptr, 2048)` finding.
- Folded in: length width from the operand/varnode size (not a guessed 32-bit);
  `copy_to_user` bounded buffer is its kernel source (arg1) via `SINK_DEST`; dedup key
  includes file + function address.

**Tier 2 — fail loud (commit `d73b5be`)**
- `detect()` now returns `(candidates, n_funcs, n_sinks, failures)`; a file that fails to
  load is reported, never dropped. CLI prints failures to stderr and exits non-zero only when
  nothing parsed.
- `model.from_dict` validates `schema_version == 7`, presence of `ops`, and `ops[i].seq == i`.
- `backward_slice`/`dest_fields` raise `SliceTooLarge` at their cap instead of truncating.
- Cache: `decompile_to_cache` raises on exit-0-with-zero-functions; the manifest records the
  function count and a mismatch/legacy cache is a miss.

**Tier 3 — linking + Z3 contract (commit `e598782`)**
- Capacity recovery extracted to `pcode/capacity.py` (allocs.py was nearing 400 lines).
- Out-param linking gated on the `INDIRECT` at the call address, not a void return — so
  `posix_memalign` (int status + pointer buffer) is recovered.
- Ambiguous links (several equally-linked allocations disagreeing on size) take the largest
  at low confidence instead of an arbitrary pick.
- `verify_candidate` requires `width_bits`/`signed`/`inclusive` (loud KeyError, no defaults).
- `_entry_block` roots dominance at the block whose start == `func.entry`.

**Tier 4 — efficiency + nits (commit `6f865fc`)**
- `find_allocations` computed once per function and threaded through capacity recovery
  (find_sinks/compare-ops were hoisted in Tier 1).
- Cache decompiles into a temp dir and atomically swaps under a per-hash lock; stale caches
  are replaced wholesale.
- Dominators iterate in reverse-postorder.
- SARIF physical-location URI points at the analyzed binary (pcode path → `properties`);
  `--jobs` rejects negatives; a bad `--function` regex fails cleanly.

## Key discovery

Ghidra's exported `succ` for a conditional block is ordered **`[false_edge, true_edge]`**
(out 0 = condition-false, out 1 = condition-true). The CBRANCH `inputs[0].addr` is NOT a
reliable "taken target" for polarity. This was pinned by decompiling the e2e cases and
checking each against its C source (see the Tier-1 debugging).

## Verification (all green)

- Full suite in Docker (`SEMBC_E2E=1 pytest tests/`): **117 passed, 0 skipped**. (On the host
  `make test` shows 28 "skipped" — those are the e2e cases, which need the Docker/Ghidra
  toolchain; `make e2e` runs them there.)
- `make e2e`: 28 passed (6 new fixtures: `pos_guard_false_branch_cap16`,
  `pos_unknown_wrapper_const_cap64`, `pos_copy_to_user_cap16`, `neg_lower_bound_guard`,
  `neg_scratch_local_caller_buf`, `neg_unknown_wrapper_flag`).
- Real driver (`./check-driver.sh`): both known highs (`RTMPDeFragmentDataFrame`,
  `RTMPGetKeyParameterWithOffset`) still Z3-confirmed, no new false positive; 15 confirmed
  total (unchanged baseline). `--jobs 1` ≡ `--jobs 4`; `--sarif` valid 2.1.0.
- `ruff check` + `ruff format --check` clean. All files < 400 lines (largest `detector.py`
  ~287).

## Still deferred (unchanged)

- **Loop sinks** — `STORE` under a CFG back-edge. `blocks` carry `loop_header`/`back_edges`
  but `model.py` does not load them; needs a confirmed positive surviving `-O1`.
- **CI** — no remote repo yet.
- Tighter guard↔length link (risk of raising false negatives; needs real-target measurement).
