# CLAUDE.md

Guidance for working in this repo.

## What this is

`binprobe` finds overflow vulnerabilities in binary drivers via six detection strategies:
(1) allocation/guard mismatches — a bounds check exists but compares against the wrong
constant, so the guard permits more bytes than the destination buffer holds;
(2) unguarded copies — a copy sink with a runtime-variable length into a fixed-size buffer
and no dominating branch constraining the length at all;
(3) store-extent overflows — constant-length writes through a function parameter exceed the
guarantee of a dominating guard on a sibling size parameter;
(4) unguarded store groups — gcc-inlined memcpy (direct STORE ops, no CALL sink) where
the write extent exceeds the struct field capacity from struct_map or field gap;
(5) command injection provenance (CWE-78) — backward-slices the command argument of
`system`/`popen`/`execve` and reports when the arg has non-constant origins (function
parameter, CALL return, LOAD from memory). Z3 chain liveness validation verifies that
tainted data written by sprintf/snprintf survives to the sink (intermediate writes that
overwrite the buffer kill the chain); and
(6) integer overflow in allocation size (CWE-190) — proves multiplication or addition in an
allocator's size argument can wrap the bitvector width, producing an undersized buffer.
Handles var*const, var+const, var<<const, and both-variable multiplication. Z3 proves
wrapping feasibility; guard checking suppresses when dominating branches prevent wrap.
Target domain is
Ghidra-decompiled kernel modules (`.ko`) and userspace binaries. The sample binary is
kept OUTSIDE the repo (never copied in); run the tool against its path directly. There
is no `data/` dir.

Python package, `src/` layout, `typer` CLI, installed via `pipx`. Entry point:
`binprobe` → `binprobe.cli:app`.

Detection is **sink-anchored data-flow over Ghidra high-pcode** — not semgrep, not regex,
not angr. All of those were removed (see "History"). The engine is deterministic and
generic: it matches only public libc/kernel function names, never any target's own symbols.

## Pipeline

Sequence lives in `cli/scan.py:run_scan()`:

1. **Decompile + cache** (`cache.py`) — run `ghidra-decomp --combined --pcode --alloc-map
   --struct-map` on the binary, cache in `~/.cache/binprobe/<sha256>/`. Cache keyed by file
   SHA-256 with manifest recording function count and `--gdt` path; reused only on hash +
   pcode count + gdt match (partial/legacy cache is a miss), re-run on mismatch or
   `--force-decomp`. Atomic swap under per-hash lock; raises if ghidra exits 0 with zero
   functions. Skipped when target is already a `*.pcode.json` directory.
2. **Detect** (`pcode/` package) — sink-anchored data-flow over per-function `*.pcode.json`.
   `detect(decomp_dir, jobs=1)` returns `(candidates, n_funcs, n_sinks, failures)`.
   Parallel across files via `ProcessPoolExecutor`; `_dedup_sort` is order-independent so
   output is identical for any `jobs` (unit-pinned in `TestParallelDetect`). Files that
   fail to load/parse go into `failures` (never silently skipped).
3. **Verify** (`verifier.py`) — splits candidates into `confirmed`/`unconfirmed`. No second
   solver call — reads `z3_status`/`z3_witness` from the candidate.
4. **Store results** — `-o DIR` writes `candidates.json`, `verified.json`, `results.sarif`
   (only with `--sarif`). No `-o`: auto-cached in `~/.cache/binprobe/results/<hash>/`.

CLI filters: `--confidence {high,medium,low}` / `--min-gap N` / `--function REGEX` /
`--checker NAME` (repeatable: `guard-mismatch`, `unguarded`, `store-extent`,
`unguarded-store`, `cmd`, `int-overflow`; default: all). SARIF 2.1.0 via `sarif.py:to_sarif`
with six rule IDs: `guard-capacity-mismatch` (CWE-787), `unguarded-copy` (CWE-120),
`store-extent-overflow` (CWE-787), `read-oob` (CWE-125), `cmd-injection-provenance`
(CWE-78, level `note`), `integer-overflow-alloc` (CWE-190). Write rules routed by
`z3.model`; read-OOB routed by sink name via `READ_OOB_SINKS`.

**Subcommands**: `binprobe cache list|clear|info` (`cli/cache_cmd.py`) and
`binprobe results list|show|clear` (`cli/results_cmd.py`).

## The detector (`src/binprobe/pcode/`)

Split into three subpackages (`ir/`, `analysis/`, `solving/`) plus the top-level
orchestrator:

**`pcode/ir/` — intermediate representation**

- `model.py` — load one `*.pcode.json` and index it: `ops[seq]`, `defmap`, `block_of_seq`,
  `varnodes`, `rodata`. `from_dict` validates: `schema_version` in `{7, 8, 9}`, `ops` key
  present, `ops[i].seq == i`. Schema 8 adds pointer markers. Schema 9 (ghidra-decomp
  ≥1.5.6) adds `arg_types`/`return_type` to CALL records.
- `cfg.py` — iterative dominator sets from `succ`/`pred` (dominance NOT in JSON), iterated
  in reverse-postorder; `Dominators.dominates(a, b)`. Accepts optional `dead_preds` set to
  ignore outgoing edges from noreturn blocks.

**`pcode/analysis/` — data-flow and sink/allocation discovery**

- `dataflow.py` — `backward_slice(vn)` → reachable varnodes + constants, crossing CAST/COPY/
  PTRADD/MULTIEQUAL/etc. `opaque` set stops walk. Raises `SliceTooLarge` at cap.
- `sinks.py` — `SINK_SPECS`: callee → length arg index (simple) or `{"count": N, "size": M}`
  (product sinks like fread/fwrite). `Sink.length_multiplier` for constant product factor.
  Dest is arg 0 unless overridden in `SINK_DEST`. Covers standard libc copy/move/set/format
  sinks, wide-char variants, NUL-terminated variants, comparison sinks (read-OOB CWE-125),
  I/O sinks, kernel copy functions, and project-specific wrappers (os_memcpy, zmemcpy).
  `READ_OOB_SINKS` marks comparison + I/O sinks for CWE-125 routing.
- `pointers.py` — `resolve_pointer(vn)` → `(base_key, offset)` folding add/sub; follows
  through one LOAD for structural keys like `"param_1/a0:4[0x10]"` (nested struct access).
  `dest_fields(dest_vn)` → struct fields a destination buffer may be loaded from.
- `allocs.py` — allocator discovery + constant sizing (`"alloc" in name` +
  `KNOWN_ALLOCATORS`, `ALLOC_SPECS`); `find_allocations` records `unknown`/`var_arg_vns`.
  `SKIP_ALLOCATORS` excludes page-order allocators.
- `capacity.py` — `recover_capacity(func, sink, allocs=None)` links buffer to allocation.
  Tier chain: (1) direct def-use from alloc return, (2) out-param via INDIRECT at call addr,
  (2a) field-matched (alloc return stored to same field dest loaded from, order-independent),
  (2b) struct field gap (byte gap between consecutive offset accesses on same base, medium
  confidence), (2c) cross-func field via `alloc_map.json` (offset 0 trusted only with type
  match), (2d) caller-param walk (3 frames max, cycle-safe, handles double-pointer params).
  Stack-based dests get local matching BEFORE struct field gap (adjacent stack variables
  are not struct fields): (2b-stack) exact local by offset match (medium). Then struct
  field gap for non-stack dests. Stack extent fallback (4b) largest local (low).
  Multiple equally-linked allocs: largest at low confidence.
  `_is_stack_dest` recognizes `storage.kind == "stack"` and RSP/ESP/_r1 register bases.
- `struct_fields.py` — `struct_field_capacity(func, dest_vn)` infers capacity from byte gap
  between consecutive pointer-offset accesses. Handles PTRADD/PTRSUB/INT_ADD with bases
  from params, CALL returns, or phi-merged pointers. `varnode_base_type` dispatches by arch
  family via `_ARCH_PARAM_REGISTERS`: on MIPS, reads param types from `func.locals` (Ghidra
  doesn't propagate DWARF types to register varnodes on MIPS); other arches use varnodes.
  `varnode_struct_capacity` delegates type lookup to `varnode_base_type`.
- `alloc_map.py` — loads `alloc_map.json`, indexes by struct-field offset. `FieldCap` carries
  size and `base_type`. `resolve_variable_cap` folds variable-size expressions to concrete.
- `callers.py` — callgraph loader + `caller_param_capacity` (interprocedural capacity walk).
  `_resolve_deref_local` bridges double-pointer patterns. `base_varnode` follows transparent
  ops to root varnode.
- `caller_types.py` — caller-site `arg_types` (schema v9) struct type recovery.
  `caller_param_type(func, dest_vn, caller_ctx)` walks callers, returns struct name when
  all agree. Used by `unguarded_stores.py` capacity recovery.
- `noreturn.py` — `NORETURN_FUNCTIONS` frozenset + `noreturn_blocks(func)` returns block IDs
  containing calls to known noreturn functions (exit, longjmp, abort, etc.). Used by
  detector and path_verify to pass `dead_preds` to Dominators, pruning phantom fall-through
  edges from noreturn blocks.
- `call_chain.py` — `build_call_chain(func_addr, callgraph, names)` reconstructs
  exported-symbol-to-sink call path. `enrich_candidates` adds `call_chain` list to each
  candidate post-detection.
- `finding_tier.py` — `classify_tier(candidate)` returns one of four tiers:
  `confirmed-bounded` (high capacity, Z3 SAT), `confirmed-local` (medium capacity),
  `suspected` (low/estimated/unguarded), `needs-context` (JNI boundary). `enrich_tiers`
  adds `finding_tier` to each candidate.
- `jni.py` — JNI boundary awareness. `is_jni_binary`/`is_jni_function` detect Java_*
  exports. `JNI_ENV_CALLS` frozenset of JNI env method names. `annotate_jni_candidates`
  adds `jni_binary`/`jni_boundary` flags.
- `checkers.py` — backward-compat re-export stub; real base in `pcode/checkers/`.
- `struct_map.py` — loads `struct_map.json`, indexes struct types by field offset for
  STORE-based capacity recovery.

**`pcode/solving/` — overflow proof strategies**

- `bounds.py` — `bound_operand_const` walks full SSA def-chain through arithmetic ops to
  accumulate a constant spread across multiple pcode ops. `plausible_guard` validates
  `0 < g ≤ 0x1000000`. Stops at LOAD/STORE/CALL/params/phi.
- `solver.py` — Z3-based guard reasoning (`check_guard_overflow`, `compare_ops`). Encodes
  compare as Z3 bitvector, asserts/negates branch edge — Z3 determines direction, polarity,
  feasibility natively. `Optimize().maximize()` finds true admitted max. Lower-bound-only
  guards return `"no_upper_bound"`; sets `ctx.solver_found_upper_bound` for unguarded
  checker. Handles signed-guard wrap, compound conditions (AND/OR/NEGATE encoded as
  `And/Or/Not`), and product sinks (divides capacity by multiplier for query).
- `unguarded.py` — `UnguardedCopyChecker`: fires when (1) no dominating branch condition
  slice intersects length slice, or (2) branches touch length but `solver_found_upper_bound`
  is False (false guards). Returns `z3_status == "not_applicable"`.
- `store_extent.py` — `check_store_extent(func, dom=None, struct_map=None)`: constant-length
  write overflows through function params. Z3 `Optimize.minimize` on sibling size param
  guards. Collects writes from STORE ops, CALL sinks, and CALLOTHER ops (GCC
  builtin_strncpy/memcpy intrinsics in Ghidra's user-defined op range ≥0x10000000).
  For 3+ params: dataflow guard-relevance check (backward-slice write dests, verify
  guarded param reaches them) suppresses cross-pointer FPs; skipped when aligned write
  groups ≥3 (copy pattern). Ratio filter (extent > guard_min × 16) catches copy-sink
  cross-pointer. Struct-size filter suppresses within-bounds writes but checks field
  capacity for call writes. Accepts optional precomputed Dominators (noreturn-aware
  from CheckContext).
- `unguarded_stores.py` — `check_unguarded_stores(func, struct_map, global_field_caps,
  caller_ctx=None, dom=None)`: STORE-based unguarded copy for gcc-inlined memcpy (zero CALL sinks).
  Groups STOREs by base, computes write extent. Capacity fallback: varnode type → caller
  `arg_types` → offset-based `infer_type` → struct_field_gap. `_is_alloc_bounded` checks
  if STORE base traces to allocator return with matching size. `_is_param_guarded` checks
  for dominating guard on sibling function parameter (via `param_guards.has_cross_param_guard`).
  Both tag findings with reduced confidence rather than suppressing.
- `cmd_injection.py` — `check_cmd_injection(func)`: CWE-78. Backward-slices command arg of
  `CMD_SINKS` (system, popen, execve, execvp, execl, execlp, dlopen, wordexp). Classifies
  non-constant origins. Z3 chain liveness validates taint survival.
- `chain_liveness.py` — `check_chain_liveness`: Z3 QF_BV verification that tainted data
  survives from buffer writer to command sink. Models taint as offset ranges; SAT = taint
  survives, UNSAT = chain dead (finding dropped). Returns True on timeout (conservative).
- `int_overflow.py` — `check_int_overflow(func, dom=None)`: CWE-190. Finds allocator calls
  where size arg contains unchecked multiplication/addition that can wrap. Handles var*const,
  var+const, var<<const, both-variable. Z3 `Optimize` proves wrap; guard checking suppresses
  when dominating branches prevent it. Both-variable: medium confidence; single-variable:
  high. Traces MULT under ADD chains. Reports `min_trigger_value`.
- `int_overflow_prove.py` — Z3 wrap proofs and candidate building, split from int_overflow.py.
  `_prove_wrap`, `_min_trigger` (pure arithmetic), `build_candidate`.
- `param_guards.py` — shared cross-param guard utilities: `find_param_varnodes` (function
  parameter varnode discovery), `guard_reaches_writes` (guard-relevance check),
  `has_cross_param_guard` (existence check for dominating guard on sibling param with
  plausible constant; no Z3). Used by both `store_extent.py` and `unguarded_stores.py`.
- `helpers.py` — shared utilities: `build_branches`, `make_slice_cache`, `addr_int`.
- `path_verify.py` — `verify_path`: post-detection feasibility. Encodes ALL dominating
  branch conditions as simultaneous Z3 constraints. Variable operands become free `BitVec`s.
  UNSAT = false positive dropped. Each candidate carries `path_verified`. Guard-to-length
  linking uses direct membership (`in0 in len_vns`) not backward-slice intersection, so
  branches on values derived from the same parameter root don't falsely constrain the length.

**`pcode/checkers/` — checker subpackage**

- `__init__.py` — `CheckContext` dataclass (includes `caller_ctx` for interprocedural type
  recovery), `Checker` base with `name`/`scope`/`check()`, registry functions. Two scopes:
  sink (per-sink, need capacity) and function (once per function, before sink loop).
  `require_sink_fields()` validates and returns narrowed fields.
- Six checker modules: `guard_capacity_mismatch.py` (sink), `unguarded.py` (sink),
  `store_extent.py` (function), `unguarded_stores.py` (function), `cmd_injection.py`
  (function), `int_overflow.py` (function). Each wraps its `solving/` counterpart.

**`pcode/detector.py` — orchestrator**

Per function: computes `noreturn_blocks`, builds `Dominators(func, dead_preds=dead)`,
builds `CheckContext` (with noreturn-aware dom), runs function-level checkers FIRST (cmd,
store-extent, unguarded-stores, int-overflow — each receives `ctx.dom`), then per-sink loop
with sink checkers (guard-mismatch listed first for priority over unguarded).
`find_allocations`, `find_sinks`, compare ops, dominators, and `backward_slice` computed
once per function. Sink-level candidates get `allocation_estimated` flag based on capacity
confidence. After checker fires, `verify_path` runs; UNSAT candidates dropped.
Function-level checkers run even with no copy sinks. `_detect_file` catches known errors
at DEBUG + broad `Exception` at WARNING.

Post-detection enrichment in `detect()`: `_dedup_sort` then `enrich_candidates` (call chain)
then JNI detection + annotation then `enrich_tiers`. All
enrichment is order-independent per candidate.

**Top-level modules (`src/binprobe/`)**

- `confidence.py` — `Confidence(str, Enum)` with `high`/`medium`/`low`, `.rank()`, `.at_least()`.
- `results_cache.py` — scan-results cache keyed by binary SHA-256.
- `cli/` — typer CLI package: `__init__.py`, `scan.py`, `cache_cmd.py`, `results_cmd.py`.

## Key design notes / gotchas

- **pcode schema v7–v9 shapes.** Addresses are bare hex (no `0x`). `ops[i]["seq"] == i`.
  Op input is varnode ref `{"vn","size","space"}` or `{"const","size"}`. CALL `inputs[0]` is
  call target; `calls[].args` stripped. `block.ops` NOT seq-sorted. `storage.kind` ∈
  {register, unassigned, compound, stack}. `locals` can be empty.
- **Guard↔length linking.** The detector links a compare to a sink length when the compare's
  operand slice shares a varnode with the length slice — not by assuming the guard sits on
  the length's def-chain. This handles the reference bug where the guard bounds a *sum*
  containing the copied length as a sub-term.
- **False guard detection.** Branches can touch the length slice through shared sub-expressions
  (protocol checks, null checks) without upper-bounding it. The solver returns
  `"no_upper_bound"` when `Optimize.maximize` yields full bitvector range, and also returns
  it early when the bound operand has no recoverable constant or fails `plausible_guard`.
  The unguarded checker reads `ctx.solver_found_upper_bound`: if False despite touching
  branches, it fires. This catches CVE-2017-14491's false guards.
- **Capacity: allocation size is argument-aware** (`ALLOC_SPECS`). Known allocators read
  only their size/count arg; `devm_*` indices shifted by 1 for device arg0. Unknown
  `*alloc*` wrappers use lone plausible size constant, but `recover_capacity` drops it when
  the copied length derives from a *variable* arg (then the constant is a flag). The
  exclusive-compare gate means `< capacity+1` (max == capacity) is a safe fit, not a bug.
- **Z3 surface.** Keep in QF_BV: `BitVec`, `ULE/ULT`, `Optimize`. Signed-compare wrap is
  modelled correctly (signed guard, unsigned overflow assertion). Exact-fit rejection
  (`max == capacity` → unsat). OR-condition handling without conservative skips.

## Deferred / not yet built

- **Loop sinks** — `STORE` under a CFG back-edge. Data is in `blocks` (`loop_header`,
  `back_edges`); needs a confirmed positive case first.

## History (why the rewrite)

Original pipeline (semgrep + regex + tautological Z3 + angr reachability) was empirically
broken — 0 findings on fixtures. All deleted and replaced by the pcode engine. Enabler:
`ghidra-decomp` v1.3.0+ `--pcode --alloc-map`, schema_version 7 (now accepts 7–9).

## Commands

```bash
make install        # pipx uninstall + install (reliably picks up source changes)
make uninstall      # pipx uninstall
make test           # lint + unit tests
make lint           # ruff check + ruff format --check + mypy
make e2e            # Docker: cross-compile the MIPS cases + run the full pipeline
make clean          # remove results dirs, decompile cache, py/pytest/ruff caches
make help           # list available targets
```

**No driver artifact lives in the repo.** Two test layers:

- **Unit** — pure-python, every `Func` built in-memory with `mkfunc`; no Ghidra, Docker or
  binary. Organized into subpackages under `tests/unit/`: `cli/`, `pcode/`, `solving/`,
  `verifier/`. Shared builders (`vn`/`const`/`op`/`blk`/`mkfunc`/`func_dict`/`calls`,
  `FIELD`, `A0`) in `tests/unit/_pcode_builders.py`. Run: `uv run pytest tests/unit/ -v`.
- **End-to-end** (`tests/e2e/`) — `make e2e` cross-compiles C cases to 9 architectures
  (MIPS LE/BE 32, ARM LE 32, ARM64, x86-64, i686, PowerPC 32 BE, MIPS64 LE, RISC-V 64 LE)
  in Docker, runs `ghidra-decomp --pcode --alloc-map` → `detect` → Z3, asserts `pos_*` =
  confirmed overflow, `neg_*` = not. 1577 passed, 263 skipped, 0 failed. Cases
  in category subdirs under `tests/e2e/cases/` with shared `stubs.c` and
  `sink.h`. Compose at `tests/docker-compose.e2e.yml`; image mounts host Ghidra read-only
  (needs Java 23+). Add coverage: write `pos_*_cap<N>` / `neg_*` function in appropriate
  category file. Pin `__attribute__((optimize("O0")))` for specific pcode shapes.
- **CVE ground truth** (`tests/e2e/cve/`) — precompiled real-world binaries with `cve.toml`.
  `test_cve.py` runs `run_scan()` and checks against expected findings. SHA-256 verified.
  15 CVEs: 17 PASS + 1 skipped (CVE-2015-5297: needs 32-bit build + new checker type).
  `check_duplicates.sh` guard prevents duplicate function names across case files.
  Runs with `BINPROBE_CVE=1`.

The real driver is checked **manually, outside the suite** against the external `.ko`.

## Conventions

- **Hard rule: no Python file may exceed 400 lines** (`src/` and `tests/` alike). Split before
  crossing it. Current largest is `test_pcode_allocs.py` (~394),
  `test_pcode_alloc_map.py` (~383), `test_pcode_detect.py` (~375),
  `capacity.py` (~373), `test_pcode_capacity.py` (~372), `test_cache.py` (~364),
  `store_extent.py` (~360), `callers.py` (~338), `int_overflow.py` (~288).
  The `cli.py` -> `cli/` package split, the `pcode/` ->
  `pcode/{ir,analysis,solving}/` subpackage splits, the `test_solver_multiplier.py`
  split, the `test_cache_gdt.py` split, the `test_int_overflow_parts.py` split,
  the `int_overflow_prove.py` extraction, and the `caller_types.py` extraction
  from `callers.py` were driven by this rule.
- Python ≥3.10, ruff for lint + format, mypy for type checking (run all before committing).
- Add new sinks in `pcode/analysis/sinks.py:SINK_SPECS` (callee → arg index for simple
  sinks, or `{"count": N, "size": M}` dict for product sinks) and allocators in
  `pcode/analysis/allocs.py:ALLOC_SPECS` (public name → size arg index) or
  `KNOWN_ALLOCATORS` — always generic public names, never a target's own symbols.
- Add a new detection strategy by subclassing `Checker` in a new module under
  `pcode/solving/` and appending to `CHECKERS` in `detector.py`.
- Keep prose/docs/commits in normal English regardless of chat style.
