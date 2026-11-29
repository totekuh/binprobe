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
   --struct-map` on the binary, cache output in `~/.cache/binprobe/<sha256>/`. Cache keyed
   by file SHA-256 with a manifest that records the function count and `--gdt` path (if
   any); reused only on hash match AND matching on-disk `*.pcode.json` count AND matching
   gdt (a partial/legacy cache or gdt mismatch is a miss), re-run on mismatch or
   `--force-decomp`. Decompiles into a temp dir then atomically swaps it in under a per-hash
   lock; raises if ghidra exits 0 with zero functions. Skipped when the target is already a
   directory of `*.pcode.json`. CLI `--gdt PATH` passes a Ghidra type archive through to
   ghidra-decomp.
2. **Detect** (`pcode/` package) — sink-anchored data-flow over the per-function
   `*.pcode.json`. Emits deduped `candidates`, sorted high-confidence first then by gap.
   `detect(decomp_dir, jobs=1)` returns `(candidates, n_funcs, n_sinks, failures)`; a file
   that fails to load/parse goes into `failures` (never silently skipped). Parallel across
   files: `jobs=1` (library default) is the serial loop; the CLI passes `--jobs` (default
   0 = one worker per CPU) over a `ProcessPoolExecutor`. The final `_dedup_sort` is
   order-independent, so output is identical for any `jobs` (unit-pinned in
   `TestParallelDetect`). The CLI prints failures to stderr and exits non-zero only when
   NOTHING parsed.
3. **Verify** (`verifier.py`) — splits candidates into `confirmed`/`unconfirmed` and formats
   the Z3 witness dict for CLI/SARIF consumers. The overflow is already Z3-proved at
   detection time (by `pcode/solving/solver.py`) for wrong-bound guards, or trivially true
   for unguarded copies (`z3_status == "not_applicable"`), so there is no second solver
   call — the verifier reads `z3_status`/`z3_witness` from the candidate and builds the
   result entry.
4. **Store results** — when `-o DIR` is given, writes `candidates.json`, `verified.json`,
   and `results.sarif` (only when `--sarif`) to that directory. When no `-o`, results are
   auto-cached in `~/.cache/binprobe/results/<hash>/` via `results_cache.py`.

CLI candidate filters `--confidence {high,medium,low}` / `--min-gap N` / `--function REGEX`
run between detect and verify (shrinking both the written file and the Z3 workload).
`--checker NAME` (repeatable) runs only named checkers: `guard-mismatch`, `unguarded`,
`store-extent`, `unguarded-store`, `cmd`, `int-overflow`. Default: all.
`sarif.py:to_sarif` renders the `verify_all` result as SARIF 2.1.0 (confirmed candidates →
`error` results). Six rule IDs: `guard-capacity-mismatch` (wrong-bound, CWE-787),
`unguarded-copy` (no bounds check, CWE-120), `store-extent-overflow` (constant-length
writes exceed guard guarantee, CWE-787), `read-oob` (comparison or I/O send reads
past buffer, CWE-125), `cmd-injection-provenance` (non-constant command arg, CWE-78,
level `note`), and `integer-overflow-alloc` (allocation size wraps, CWE-190). Write rules
routed by `z3.model`; read-OOB routed by sink name via `READ_OOB_SINKS`. CWE taxonomy
included.

**Subcommands** beyond `scan`: `binprobe cache list|clear|info` (inspect/manage the
decompilation cache) and `binprobe results list|show|clear` (inspect/manage cached scan
results). Implemented in `cli/cache_cmd.py` and `cli/results_cmd.py`.

## The detector (`src/binprobe/pcode/`)

Split into three subpackages (`ir/`, `analysis/`, `solving/`) plus the top-level
orchestrator:

**`pcode/ir/` — intermediate representation**

- `model.py` — load one `*.pcode.json` and index it: `ops[seq]` (seq == index), `defmap`
  (output vn → defining seq), `block_of_seq`, `varnodes`, `rodata` (addr → value).
  `from_dict` validates loudly: `schema_version` in `{7, 8, 9}`, `ops` key present,
  `ops[i].seq == i`. Schema 8 adds pointer markers to varnode type annotations. Schema 9
  (ghidra-decomp ≥1.5.6) adds `arg_types` and `return_type` to CALL records. `arg_types`
  consumed by `caller_types.py` for struct type recovery in unguarded-stores capacity.
- `cfg.py` — iterative dominator sets from `succ`/`pred` (dominance is NOT in the JSON),
  iterated in reverse-postorder; `Dominators.dominates(a, b)`. `_entry_block` roots at the
  block whose start == `func.entry`.

**`pcode/analysis/` — data-flow and sink/allocation discovery**

- `dataflow.py` — `backward_slice(vn)` → reachable varnodes + constants, crossing CAST/COPY/
  PTRADD/MULTIEQUAL/etc. uniformly. `opaque` set stops the walk at given opcodes. Raises
  `SliceTooLarge` at its cap instead of returning a truncated slice.
- `sinks.py` — generic copy-call sinks (`SINK_SPECS`: callee → length arg index, or a
  `{"count": N, "size": M}` dict for product sinks like `fread`/`fwrite` where the
  effective length is arg[size] × arg[count]). `Sink.length_multiplier` carries the
  constant factor when one of the two product args is constant (both-variable → skip).
  Dest is arg 0 unless overridden in `SINK_DEST` (`copy_to_user` → arg 1: the bounded
  buffer is its kernel source, not the user destination; also includes I/O sinks: `recv`,
  `read`, `write`, `send`, `sendto`, `pread`, `pread64`, `recvfrom`). Core copy sinks:
  `memcpy`, `memmove`, `memset`, `strncpy`, `strncat`, `strlcpy`, `strlcat`, `snprintf`,
  `vsnprintf`, `sprintf`, `vsprintf`, `fgets`, `stpcpy`, `stpncpy`, `strcat`, `strcpy`,
  `strscpy`, `copy_from_user`, `copy_to_user`. Underscore-prefixed variants:
  `__memcpy`, `__memmove`, `_memcpy`, `_memmove`, `_copy_from_user`. Wide-char sinks
  (`wmemcpy`, `wmemmove`, `wmemset`, `wcsncpy`, `wcsncat`) and NUL-terminated variants
  (`wcscpy`, `wcscat`, `gets`, `realpath`, `getwd`) are also tracked. Comparison sinks
  (`memcmp`, `strncmp`, `strncasecmp`, `bcmp`) detect read-OOB (CWE-125) using the same
  guard-proof engine. Project-specific wrappers with identical arg layout:
  `os_memcpy`/`os_memmove`/`os_memset` (wpa_supplicant), `zmemcpy` (zlib). `gets_s` has
  length at arg 1; `SINK_DEST["realpath"] = 1`. `READ_OOB_SINKS` set marks sinks where
  overflow is a read (comparison + I/O send), used by SARIF for CWE-125 routing.
- `pointers.py` — `resolve_pointer(vn)` → `(base_key, offset)` folding add/sub offsets;
  follows through one LOAD to produce structural keys like `"param_1/a0:4[0x10]"` for
  nested struct access (`s->inner->buf`), enabling correct grouping across instruction
  addresses. `dest_fields(dest_vn)` → the set of struct fields a destination buffer may
  be loaded from.
- `allocs.py` — allocator discovery + constant sizing only (`"alloc" in name` +
  `KNOWN_ALLOCATORS`, `ALLOC_SPECS`); `find_allocations` records `unknown`/`var_arg_vns`.
  `SKIP_ALLOCATORS` excludes page-order allocators. `xmalloc` tracked (`{"size": 0}`).
- `capacity.py` — `recover_capacity(func, sink, allocs=None)` links a buffer to its
  allocation (direct / out-param via INDIRECT / field-matched / cross-func field via
  alloc_map / caller-param walk / struct field gap; see below) and the stack local/extent
  fallback. `_is_stack_dest` recognizes both `storage.kind == "stack"` and RSP/ESP register
  bases. `_stack_local_capacity` matches the exact local by pointer offset (medium
  confidence); `_stack_capacity` returns the largest local (low confidence).
- `struct_fields.py` — `struct_field_capacity(func, dest_vn)` infers capacity from the
  byte gap between consecutive pointer-offset accesses on the same base.  Uses
  `resolve_pointer` internally so it handles PTRADD (MIPS/ARM), PTRSUB (MIPS/ARM),
  and INT_ADD (x86-64), with bases from function parameters, CALL returns, or phi-merged
  pointers. Returns `(gap, detail)` or `(None, None)`. Used by capacity tier 2b.
- `alloc_map.py` — loads `alloc_map.json` from ghidra-decomp `--alloc-map`, indexes by
  struct-field offset. `FieldCap` carries size (or None for variable), `base_type` for
  disambiguation. `pick_field_cap` resolves colliding offsets. `resolve_variable_cap`
  folds a variable-size allocation's pcode expression to a concrete floor.
- `callers.py` — callgraph loader + interprocedural capacity walker.
  `caller_param_capacity` traces a dest parameter up the callgraph (bounded by 3 frames,
  cycle-safe). `_resolve_deref_local` bridges `&tracking_ptr` → pointed-to value for
  double-pointer patterns (`func(buf, ..., &pos)`). `base_varnode` follows transparent
  ops to the root varnode, with early-out for param vns (avoids SSA phi/indirect cycles).
- `caller_types.py` — caller-site `arg_types` (schema v9) struct type recovery. Reads
  `arg_types` from caller CALL records to recover the struct type of a callee's parameter
  when the callee's own varnode type annotation is too generic (e.g. `u8 *`).
  `_parse_struct_type` extracts struct name from pointer type, filtering primitives via
  `_PRIMITIVE_NAMES` frozenset. `caller_param_type(func, dest_vn, caller_ctx)` walks
  callers and returns struct name when all callers agree. Used by `_recover_capacity` in
  `unguarded_stores.py` as a fallback between varnode type and offset-based inference.
- `checkers.py` — backward-compat re-export stub. Real checker base moved to
  `pcode/checkers/` subpackage (see below).
- `struct_map.py` — loads `struct_map.json` from ghidra-decomp `--struct-map`. Indexes
  struct types by field offset for STORE-based capacity recovery. `StructMap.load(path)`
  returns the map (or empty on missing file). Used by `check_unguarded_stores` to look up
  field capacities from DWARF-derived struct layouts.

**`pcode/solving/` — overflow proof strategies**

- `bounds.py` — guard bound constant extraction. `bound_operand_const` walks the full
  SSA def-chain through arithmetic ops (ADD/SUB/MULT/shift) to accumulate a constant
  that may be spread across multiple pcode ops. `plausible_guard` checks the result.
  `_fold_const` is the recursive walker; stops at LOAD/STORE/CALL/params/phi.
- `solver.py` — Z3-based guard reasoning utilities for the wrong-bound bug class
  (`check_guard_overflow`, `compare_ops`). For each dominating branch, encodes the compare as a Z3 bitvector
  expression and asks: does a length exist that passes the guard AND exceeds capacity? The
  solver natively handles direction, polarity, `BOOL_NEGATE`, AND/OR — no manual truth
  table. Uses `Optimize().maximize()` to find the true admitted max. Lower-bound guards (no
  upper bound on length) return `"no_upper_bound"` (distinct from `None` = tight bound or
  unevaluable); the checker sets `ctx.solver_found_upper_bound` when a real upper bound is
  found, so the unguarded checker knows whether touching branches are real guards or false
  guards (protocol checks, lower bounds). Signed-guard wrap (negative length → huge `size_t`
  copy) is modelled correctly because the guard uses signed comparison while the overflow
  assertion is unsigned. For product sinks (`length_multiplier > 1`), the solver divides
  capacity by the multiplier for the Z3 query, then scales `max_len` and `witness` back to
  bytes for reporting. Also exports `compare_ops(func)` used by the detector.
- `unguarded.py` — `UnguardedCopyChecker(Checker)`: detects the missing-bounds-check bug
  class. Fires when NO dominating branch's condition slice intersects the length slice, OR
  when branches touch the length but `ctx.solver_found_upper_bound` is False (the solver
  proved none provide an upper bound — false guards like protocol checks or lower bounds).
  Returns `z3_status == "not_applicable"` with a trivial witness (`capacity + 1`).
- `store_extent.py` — `check_store_extent(func)`: function-level detection pass for
  constant-length write overflows. Finds all STORE ops and constant-length copy CALLs
  through function parameters, computes max write extent, checks dominating guards on
  sibling size parameters via Z3 `Optimize.minimize`. Returns candidate dicts with
  `guard_type == "store_extent"`. Self-contained (builds own Dominators, branches,
  compare ops). V1 handles param-based destinations only (not struct-field pointers).
- `unguarded_stores.py` — `check_unguarded_stores(func, struct_map, global_field_caps,
  caller_ctx=None)`: STORE-based unguarded copy detection for functions where gcc inlines
  memcpy into direct STORE ops (zero CALL sinks). Groups STOREs by base pointer, computes
  write extent per group. `_recover_capacity` fallback chain: varnode type annotation →
  caller-site `arg_types` (schema v9, via `caller_param_type`) → offset-based `infer_type`
  → `struct_field_gap`. Returns candidates with `guard_type == "unguarded_store"`. This is
  how CVE-2020-24490 (BleedingTooth, capacity 31 from struct_map) and CVE-2020-12654
  (mwifiex WMM overflow, capacity 230 from struct_map via varnode type) are detected.
- `cmd_injection.py` — `check_cmd_injection(func)`: command injection provenance checker
  (CWE-78). Backward-slices the command argument of `system`/`popen`/`execve`/etc. and
  classifies non-constant origins (param, call_return, load). For stack buffers written by
  sprintf/snprintf, `_find_buffer_writers` traces format-call arguments for variable origins.
  `_find_fmt_calls` is a fallback when deep arg tracing fails. Z3 chain liveness validation
  (`chain_liveness.py`) verifies that tainted data survives from the buffer writer to the
  command sink. `CMD_SINKS` dict: system, popen, execve, execvp, execl, execlp, dlopen,
  wordexp. Returns candidates with `guard_type == "cmd_injection"`, `z3_status == "sat"`.
- `chain_liveness.py` — `check_chain_liveness(func, writer_seq, sink_seq, buf_vn,
  taint_capacity)`: Z3-based verification that tainted data written by sprintf/snprintf
  survives to the reader (system/popen). Collects intervening STORE ops and buffer-writing
  CALLs (memset, memcpy, etc.) between writer and reader. Models taint as QF_BV offset
  ranges: a free `BitVec` offset must be (a) in the taint range [0, capacity) and (b) NOT
  in any killed range. SAT = tainted byte survives (chain live). UNSAT = all bytes
  overwritten (chain dead, finding dropped). Returns True on timeout (conservative).
  Uses `resolve_pointer` for buffer base identity.
- `int_overflow.py` — `check_int_overflow(func)`: integer overflow in allocation size
  (CWE-190). Finds allocator calls where the size argument contains unchecked
  multiplication or addition that can wrap. Handles var*const (single-variable),
  var+const, var<<const (treated as var*2^shift), and both-variable multiplication
  (the pixman `height*stride` pattern). Z3 `Optimize` proves wrapping feasibility;
  guard checking via `_check_guard_on_var` suppresses when dominating branches prevent
  wrap. For both-variable, guards must bound at least one operand below sqrt(2^w).
  Returns candidates with `guard_type == "int_overflow"`, `z3_status == "sat"`.
  Both-variable findings at medium confidence; single-variable at high.
- `helpers.py` — shared utilities for function-scope checkers: `build_branches(func)`,
  `make_slice_cache(func)`, `addr_int(hex_str)`. Extracted from store_extent.py and
  int_overflow.py to avoid duplication.
- `path_verify.py` — `verify_path(func, sink, capacity, width_bits)`: post-detection
  feasibility check. Encodes ALL dominating branch conditions between function entry and
  the sink as a single Z3 `Optimize` query with symbolic bounds (variable guard operands
  become free `BitVec`s). Supports `INT_EQUAL`/`INT_NOTEQUAL` as path constraints. Returns
  `True` (SAT — overflow feasible), `False` (UNSAT — false positive, candidate dropped),
  or `None` (no encodable constraints — trivially unguarded). Each candidate carries a
  `path_verified` field.

**`pcode/checkers/` — checker subpackage**

- `__init__.py` — `CheckContext` dataclass (single flat context with optional sink-level
  fields; includes `caller_ctx: dict | None` for interprocedural type recovery),
  `Checker` base class with `name`/`scope`/`check()`, registry functions
  (`sink_checkers`, `function_checkers`, `all_checkers`, `checker_names`). Lazy init avoids
  circular imports. `require_sink_fields()` validates and returns narrowed sink-level fields
  (`dom`, `sliced`, `capacity`, `len_vns`, `width_bytes`) or raises `ValueError`; sink
  checkers destructure the tuple for mypy-safe typed locals.
- `guard_capacity_mismatch.py` — `GuardCapacityMismatchChecker` (name="guard-mismatch",
  scope="sink"). Z3 guard proof. Moved from solver.py.
- `unguarded.py` — `UnguardedCopyChecker` (name="unguarded", scope="sink"). Missing
  bounds check detection. Moved from solving/unguarded.py.
- `store_extent.py` — `StoreExtentChecker` (name="store-extent", scope="function"). Thin
  wrapper around solving/store_extent.py.
- `unguarded_stores.py` — `UnguardedStoreChecker` (name="unguarded-store",
  scope="function"). Thin wrapper around solving/unguarded_stores.py. Passes
  `ctx.caller_ctx` through for schema v9 `arg_types` struct type recovery.
- `cmd_injection.py` — `CmdInjectionChecker` (name="cmd", scope="function"). Thin wrapper
  around solving/cmd_injection.py.
- `int_overflow.py` — `IntOverflowChecker` (name="int-overflow", scope="function"). Thin
  wrapper around solving/int_overflow.py.

Sink checkers run per-sink (need capacity). Function checkers run once per function (before
the sink loop). `--checker` CLI flag filters by checker name.

**`pcode/detector.py` — orchestrator**

- For each function: builds `CheckContext`, runs function-level checkers FIRST (cmd injection,
  store-extent, unguarded-stores, int-overflow), then per-sink loop with sink-level checkers
  (guard-mismatch, unguarded). `GuardCapacityMismatchChecker` is listed first among sink
  checkers (more specific: wrong bound) so it takes priority over `UnguardedCopyChecker`.
  `find_allocations`, `find_sinks`, the compare-op list, dominators and per-varnode
  `backward_slice` are each computed once per function; the per-sink loop only re-tests
  dominance and runs the checkers. After a checker fires, `verify_path` runs a
  simultaneous multi-guard Z3 check; UNSAT candidates (false positives) are dropped.
  Function-level checkers (cmd injection, store-extent, unguarded-stores) run even when
  no copy sinks exist — no duplicate dispatch in the no-sinks path.
- `_detect_file` is the per-file isolation boundary. Catches known errors
  (`ValueError, KeyError, OSError, SliceTooLarge`) at DEBUG + a broad `Exception`
  catch at WARNING for unexpected types. A single malformed function never crashes
  the scan.

**Top-level modules (`src/binprobe/`)**

- `confidence.py` — `Confidence(str, Enum)` with `high`/`medium`/`low` plus `.rank()` and
  `.at_least()` for filtering. Used by CLI, checkers, and capacity.
- `results_cache.py` — scan-results cache keyed by binary SHA-256
  (`~/.cache/binprobe/results/<hash>/`). Mirrors the decompilation cache pattern from
  `cache.py`.
- `cli/` — typer CLI package: `__init__.py` (app + main callback), `scan.py` (pipeline
  driver), `cache_cmd.py` (`binprobe cache` subcommands), `results_cmd.py` (`binprobe
  results` subcommands).

## Key design notes / gotchas

- **pcode schema v7–v9 shapes.** Addresses are bare hex (no `0x`). `ops[i]["seq"] == i`
  (index directly). An op input is a varnode ref `{"vn","size","space"}` or an inlined
  `{"const","size"}`. A CALL op's `inputs[0]` is the call target; `calls[].args` has it
  stripped. `block.ops` is NOT seq-sorted. `storage.kind` ∈ {register, unassigned, compound,
  stack}. `locals` can be empty.
- **Guard↔length linking (the core analysis).** A naive "slice the length → find the guard"
  FAILS on the reference bug: the copied length is bare `__n` but the guard bounds a *sum*
  (`__n + field <= __n_00 + 0x92a`). They relate only through a shared sub-term. The detector
  links a compare to a sink length when the compare's operand slice shares a varnode with the
  length slice — not by assuming the guard sits on the length's own def-chain
  (`detector.py:detect_in_func`).
- **Guard direction + polarity** (`pcode/solving/solver.py`). Linking a compare is not
  enough — the solver must know which operand is the length (from slice intersection in
  `detector.py`) and what edge the sink runs on (`succ[0]`=condition-false,
  `succ[1]`=condition-true). Instead of a hand-rolled truth table, the compare is encoded as
  a Z3 bitvector expression and the branch edge is asserted or negated — Z3 natively
  determines whether the guard is an upper bound, lower bound, or unconstrained. Lower-bound
  guards (no upper ceiling on length) are filtered out (`Optimize.maximize` returns the full
  bitvector range). The bound constant is harvested from the non-length operand through
  value-arithmetic (INT_ADD/SUB/MULT/shift), stopping at LOAD/STORE/CALL/PTRADD/PTRSUB;
  `plausible_guard` keeps `0 < g ≤ 0x1000000`, below the `0xfff00000` bitmask floor.
  Condition chains through `BOOL_NEGATE`, `AND`, `OR` are encoded recursively as
  `Not(...)`, `And(...)`, `Or(...)` — no conservative skip for any combination.
- **False guard detection** (`pcode/solving/solver.py` + `unguarded.py`). Branches can touch
  the length slice through shared sub-expressions (protocol checks, character comparisons,
  null checks) without actually upper-bounding it. The solver returns `"no_upper_bound"`
  (not `None`) when `Optimize.maximize` yields the full bitvector range, and sets
  `ctx.solver_found_upper_bound = True` only for real bounds (tight or overflow). The
  unguarded checker reads this flag: if branches touch the length but no real upper bound
  was found, it fires. This catches CVE-2017-14491 where `INT_LESS(v, '0')` and
  `INT_NOTEQUAL(v, 0)` share locals with the copy length but are not bounds checks.
  Additionally, `check_guard_overflow` returns `"no_upper_bound"` early when the compare's
  bound operand has no recoverable constant, or when the constant is below capacity and
  fails `plausible_guard` — preventing unevaluable guards (data comparisons, protocol
  checks with tiny constants) from suppressing the unguarded checker.
- **Unguarded-copy detection** (`pcode/solving/unguarded.py`). Fires in two cases: (1) NO
  dominating branch's condition slice intersects the length slice, or (2) branches touch
  the length but `solver_found_upper_bound` is False. Case 2 handles false guards. No Z3
  needed in either case; case 1 is a pure set-intersection check, case 2 reads the flag
  the solver already set. Returns `z3_status == "not_applicable"` with a trivial witness.
- **Checker dispatch** (`pcode/checkers/`). Two scopes: sink checkers
  (`GuardCapacityMismatchChecker`, `UnguardedCopyChecker`) run per-sink with capacity;
  function checkers (`StoreExtentChecker`, `UnguardedStoreChecker`, `CmdInjectionChecker`)
  run once per function. Among sink checkers, guard-mismatch is listed first — first match
  wins, preventing double-reporting. `--checker` CLI flag filters by checker name.
- **Capacity linking** (`pcode/analysis/capacity.py:recover_capacity`) — buffer →
  allocation, high confidence only when actually linked:
  1. *direct* — the destination derives (def-use) from an allocation's return (`p = alloc(n);
     memcpy(p, ...)`);
  2. *out-param* — an allocator that returns its buffer through a pointer argument
     (`os_alloc_mem(&p, n)`, or `posix_memalign` which also returns a status): gated on an
     `INDIRECT` at the call address whose output reaches the dest, NOT on a void return.
  2. *field-matched* — the allocation's return is stored into a struct field the destination
     is loaded from (`allocation_fields` ∩ `dest_fields`). Order-independent: on the
     reference bug the alloc is textually *after* the sink.
  2b. *struct field gap* — when the dest is at a constant offset from a base pointer and
     another offset access on the same base exists at a higher offset, the byte gap is the
     field capacity. Medium confidence. Uses `resolve_pointer` so it handles INT_ADD
     (x86-64), PTRADD (x86-64 with scaling, MIPS), PTRSUB (MIPS/ARM), and bases from
     function parameters, CALL returns, or phi-merged pointers. This is how
     CVE-2017-14493 recovers capacity 16 for `state->mac[16]` (offsets 152..168) and
     CVE-2015-1863 recovers capacity 36 for `dev->oper_ssid[32]` (offsets 884..920 on
     a CALL return base through a phi node).
  2c. *cross-func field* — `alloc_map.json` from ghidra-decomp `--alloc-map` indexes
     allocations by struct-field offset globally. When the dest traces to a field but no
     in-function allocation matches, the alloc map provides the size (including variable-size
     entries resolved via `resolve_variable_cap` const-folding). Offset 0 entries are only
     trusted when the dest pointer's varnode type annotation matches an alloc_map entry's
     `base_type` (via `_base_type_from_key`); without type info, offset 0 is still skipped
     to avoid false positives from the first field of unrelated structs.
  2d. *caller-param walk* — `caller_param_capacity` traces the dest through function
     parameters up the callgraph (3 frames max, cycle-safe). For each caller, checks stack
     locals, alloc-map fields, and recurses. `_resolve_deref_local` handles double-pointer
     params: `&tracking_ptr` → what the pointed-to variable was assigned from → recursive
     walk with that value and its offset. This is how CVE-2017-14491 recovers capacity 1535
     (1547 buffer − 12 byte write offset) through 3 call frames.
  When several equally-linked allocations disagree on size, the largest is taken at *low*
  confidence (never arbitrarily picked). Otherwise it falls back to the single / smallest
  constant allocation (low) or a stack local — and the stack path applies ONLY when the
  dest is based on a stack slot (`storage.kind == "stack"` OR an RSP/ESP register base),
  so a param/global/heap dest with an unrelated scratch local can't borrow that local's
  size. Stack recovery has two tiers: (4a) `_stack_local_capacity` matches
  `resolve_pointer` offset against `abs(local.stack_offset)` to find the exact local and
  returns its size at medium confidence; (4b) `_stack_capacity` returns the largest local
  as a low-confidence fallback. This is how CVE-2020-8597 recovers capacity 256 for
  `rhostname[256]` in `eap_request` / `eap_response`.
- **Allocation size is argument-aware** (`pcode/analysis/allocs.py:ALLOC_SPECS`). Known
  public allocators are read only at their size (or count*size) argument;
  `__kmalloc(size, flags)` reads arg0, so a GFP-flags constant is never mistaken for the
  capacity. `devm_*` managed allocators carry the struct device at arg0, so their size/count
  indices are shifted right by one (`devm_kmalloc {"size":1}`,
  `devm_kcalloc {"count":1,"size":2}`) — without the spec they would hit the generic
  fallback and mis-read the device pointer or flags. `krealloc`/`realloc` take the pointer
  at arg0 (`{"size":1}`). Unknown `*alloc*` wrappers fall back to the lone plausible size
  constant — but `recover_capacity` drops such a wrapper when the copied length derives from
  one of its *variable* args (then the constant is a flag and the variable is the real size:
  `p = acme(n, GFP); memcpy(p, src, n)`), which keeps the real
  `RTMP_AllocateFragPacketBuffer(ptr, 2048)` finding while refusing the flag. The
  exclusive-compare gate means a `< capacity+1` bound (max == capacity, found by
  `Optimize.maximize`) is a safe fit, not a one-byte bug.
- **Z3 does real work at detection time** (`pcode/solving/solver.py`). Each wrong-bound
  candidate is proven by a bitvector query that encodes the actual pcode compare (including
  condition chains through AND/OR/NEGATE) and asserts the branch edge — the solver determines
  direction, polarity, and feasibility from the comparison semantics. Its concrete value:
  signed-compare wrap (a negative length permitted by a signed guard reads as a huge
  `size_t`), exact-fit rejection (`max == capacity` → unsat), and OR-condition handling (the
  solver determines whether the length-bounding disjunct is the one that fires, without
  conservative skips). Keep the Z3 surface in QF_BV: `BitVec`, `ULE/ULT`, `Optimize`.
- **Path verification** (`pcode/solving/path_verify.py`). After a checker produces a
  candidate, all dominating branch conditions are encoded as simultaneous Z3 constraints
  in a single `Optimize` session. Variable guard operands become free `BitVec`s (symbolic
  bounds). If UNSAT — no feasible execution path overflows — the candidate is dropped.
  This catches false positives that individual per-guard checks cannot: guards that
  individually look insufficient but collectively constrain the length within capacity.

## Deferred / not yet built

- **Loop sinks** — `STORE` under a CFG back-edge (copy loops). `blocks` expose `loop_header`
  and `back_edges`, so the data is there; detection is a planned follow-up (most copy loops
  have variable bounds → nothing to flag, so it needs a confirmed positive case first).

## History (why the rewrite)

The original pipeline was semgrep + regex constant-scraping + a tautological Z3 stage +
an angr stage that proved only reachability. On the installed semgrep (1.176.0) it returned
0 allocation findings on the fixtures — empirically broken, not just weak — and the
comparator paired every alloc constant with every guard constant with no data-flow link.
All of it (`scanner.py`, `comparator.py`, `verifier.py`'s old form, `symbolic.py`,
`address_resolver.py`, `rules/`, semgrep + angr deps) was deleted and replaced by the
pcode engine above. Enabler: `ghidra-decomp` v1.3.0+ `--pcode --alloc-map` (spec at
`~/tools/ghidra-decomp/HANDOFF_pcode_export.md`), schema_version 7 (now accepts 7–9).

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
  binary. Tests are organized into subpackages under `tests/unit/`:
  `cli/test_cache.py` (cache management + corrupt manifest),
  `cli/test_cache_gdt.py` (`--gdt` passthrough + cache invalidation on gdt mismatch),
  `cli/test_cache_cmd.py` (`binprobe cache` list/clear/info subcommands),
  `cli/test_cli_sarif.py` (CLI + SARIF output),
  `cli/test_results_cache.py` (results cache read/write/list),
  `cli/test_results_cmd.py` (`binprobe results` list/show/clear subcommands),
  `test_confidence.py` (Confidence.rank + at_least filtering),
  `pcode/test_pcode_model.py` (model/cfg/dataflow/pointers + load/from_dict failures +
  resolve_pointer edge paths + backward_slice phi + shared_varnodes),
  `pcode/test_pcode_allocs.py` (alloc sizing + sink specs),
  `pcode/test_pcode_capacity.py` (capacity linking + _stack_capacity array/edge paths),
  `pcode/test_pcode_capacity_offset0.py` (offset-0 type disambiguation in cross-func capacity),
  `pcode/test_checker_context.py` (CheckContext.require_sink_fields validation + checker guards),
  `pcode/test_pcode_stack_local.py` (RSP/ESP stack local capacity + _is_stack_dest),
  `pcode/test_pcode_struct_fields.py` (struct field gap capacity),
  `pcode/test_pcode_alloc_map.py` (alloc map loading/cross-func/caller walk),
  `pcode/test_pcode_detect.py` (guard/polarity/parallel/checker ordering/no-sinks dispatch),
  `pcode/test_pcode_dedup.py` (dedup_sort deduplication and sort order),
  `pcode/test_pcode_failures.py` (detector failure paths: empty dir, all-fail,
  SliceTooLarge, unexpected exceptions, log levels),
  `pcode/test_struct_map.py` (StructMap loading, field lookup, missing file),
  `solving/test_solver.py` (Z3 guard reasoning),
  `solving/test_solver_edges.py` (64-bit bitvectors, nested compound guards,
  multiple compares, bound arithmetic, signed exact-fit),
  `solving/test_solver_folding.py` (multi-step bound constant folding),
  `solving/test_solver_multiplier.py` (product sink length_multiplier),
  `solving/test_store_extent.py` (store-extent overflow detection),
  `solving/test_unguarded.py` (unguarded-copy detection),
  `solving/test_unguarded_stores.py` (STORE-based unguarded copy detection),
  `solving/test_cmd_injection.py` (command injection provenance checker),
  `solving/test_chain_liveness.py` (Z3 chain liveness validation),
  `solving/test_path_verify.py` (Z3 path feasibility verification),
  `solving/test_int_overflow.py` (CWE-190 int overflow checker integration),
  `solving/test_int_overflow_parts.py` (int overflow building blocks: trace/extract/prove),
  `verifier/test_verifier.py` (including unguarded-copy witness format). The shared builders (`vn`/`const`/`op`/`blk`/`mkfunc`/
  `func_dict`/`calls`, `FIELD`, `A0`) live in `tests/unit/_pcode_builders.py` — a
  non-collected helper (leading underscore) imported as a sibling module. Run with
  `uv run pytest tests/unit/ -v`.
- **End-to-end** (`tests/e2e/`) — `make e2e` cross-compiles authored C cases to 9
  architectures (MIPS LE/BE 32, ARM LE 32, ARM64, x86-64, i686, PowerPC 32 BE,
  MIPS64 LE, RISC-V 64 LE) in Docker, runs the real
  `ghidra-decomp --pcode --alloc-map` → `detect` → Z3 pipeline, and asserts
  every `pos_*` is a confirmed overflow and every `neg_*` is not.
  104 tests × 9 arches = 936 parametrizations; 842 pass, 110 skipped
  (RISC-V all skipped: Ghidra `FUN_ram_*` naming; PowerPC 2 ARCH_SKIP).
  Cases are split into category subdirectories under `tests/e2e/cases/`:
  `allocs/alloc_variants.c`, `guards/guard_basic.c`, `guards/guard_compound.c`,
  `negatives/negatives.c`, `sinks/sink_io.c`, `sinks/sink_string.c`,
  `sinks/sink_wchar.c`, `sinks/sink_buffered_io.c`, `sinks/sink_wrappers.c`,
  `sinks/sink_compare.c`, `sinks/sink_cmd.c`, `allocs/int_overflow.c`,
  `structural/structural.c`, `unguarded/unguarded.c` — with
  shared `stubs.c` (local sink/allocator stubs so each call
  stays a named direct call; a PIC `.so` otherwise collapses imports into `_MIPS_STUBS_`)
  and `sink.h`. `tests/e2e/build.sh` handles cross-compilation. The compose file lives at
  `tests/docker-compose.e2e.yml` (its build context / app mount are the repo root, `..`);
  the image (`tests/Dockerfile.e2e`) mounts the host Ghidra read-only
  (`GHIDRA_INSTALL_DIR`, needs Java 23+); `.c` sources are tracked, binaries/pcode are
  gitignored build artifacts. CI downloads the latest Ghidra release automatically. Add
  coverage by writing a `pos_*_cap<N>` / `neg_*` function in the appropriate category file.
  A fixture that needs a specific pcode condition shape can pin its own
  `__attribute__((optimize("O0")))` (e.g. `pos_compound_and_guard_cap16` /
  `neg_or_guard_conservative`, which need a single BOOL_AND / BOOL_OR branch that the
  file's `-O1` would split into two).

- **CVE ground truth** (`tests/e2e/cve/`) — precompiled real-world binaries with `cve.toml`
  metadata. `test_cve.py` calls `run_scan()` and checks results against expected findings.
  SHA-256 hash verification on each binary before decomp (catches corrupt/overwritten
  test binaries). 15 CVEs: 12 PASS + 1 partial + 1 xfail + 1 skipped.
  CVE-2017-14491 (dnsmasq `add_resource_record` heap overflow) PASS,
  CVE-2017-14493 (dnsmasq `dhcp6_maybe_relay` stack overflow) PASS,
  CVE-2026-53921 (odhcpd `build_ia` store-extent overflow) PASS,
  CVE-2020-8597 (pppd `eap_response` signed guard mismatch PASS, `eap_request` unguarded xfail),
  CVE-2015-1863 (wpa_supplicant `p2p_add_device` unguarded memcpy into heap struct field) PASS,
  CVE-2020-24490 (BleedingTooth `process_adv_report` inlined memcpy, STORE-based detection) PASS,
  CVE-2026-36356 (MeiG GoAhead router `FUN_0003c6d8` command injection, `system() ← sprintf`) PASS,
  CVE-2014-9766 (pixman `_pixman_bits_image_init` both-variable int overflow in malloc size) PASS,
  CVE-2026-102805 (stb_image_write `stbi_write_png_to_mem` allocation size wrap) PASS,
  CVE-2015-5297 (pixman `general_composite_rect` pointer arithmetic wrap) xfail (not CWE-190, 32-bit only),
  CVE-2020-35738 (WavPack `pack_init` var*const int overflow in malloc size) PASS,
  CVE-2026-41445 (KissFFT `kiss_fftndr_alloc` both-variable int overflow, 32-bit binary) PASS,
  CVE-2022-27114 (HTMLDoc `image_load_jpeg`/`image_load_png` three-term int overflow in malloc size) PASS,
  CVE-2020-12653 (mwifiex `mwifiex_cmd_append_vsie_tlv`) skipped (gcc inlines memcpy via tail call JMP, no CALL boundary in pcode),
  CVE-2020-12654 (mwifiex `mwifiex_ret_wmm_get_status`) PASS (capacity 230 from struct_map `mwifiex_private` via varnode type + highvar fallback).
  Runs under `make e2e` with `BINPROBE_CVE=1`.

The real driver is checked only **manually, outside the suite**: run the installed CLI
against the external `.ko` and confirm the known highs still surface.

## Conventions

- **Hard rule: no Python file may exceed 400 lines** (`src/` and `tests/` alike). Split before
  crossing it. Current largest is `int_overflow.py` (~399), `test_pcode_allocs.py` (~394),
  `test_pcode_alloc_map.py` (~383), `test_pcode_detect.py` (~375),
  `test_pcode_capacity.py` (~372), `test_cache.py` (~364),
  `store_extent.py` (~356), `capacity.py` (~369), `callers.py` (~338).
  The `cli.py` -> `cli/` package split, the `pcode/` ->
  `pcode/{ir,analysis,solving}/` subpackage splits, the `test_solver_multiplier.py`
  split, the `test_cache_gdt.py` split, the `test_int_overflow_parts.py`
  split, and the `caller_types.py` extraction from `callers.py` were driven by this rule.
- Python ≥3.10, ruff for lint + format, mypy for type checking (run all before committing).
- Add new sinks in `pcode/analysis/sinks.py:SINK_SPECS` (callee → arg index for simple
  sinks, or `{"count": N, "size": M}` dict for product sinks) and allocators in
  `pcode/analysis/allocs.py:ALLOC_SPECS` (public name → size arg index) or
  `KNOWN_ALLOCATORS` — always generic public names, never a target's own symbols.
- Add a new detection strategy by subclassing `Checker` in a new module under
  `pcode/solving/` and appending to `CHECKERS` in `detector.py`.
- Keep prose/docs/commits in normal English regardless of chat style.
