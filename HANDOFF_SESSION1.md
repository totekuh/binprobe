# Session 1 Handoff — Pipeline audit + decided rewrite to high-pcode data-flow

## What Was Done

- **Read and audited the whole pipeline.** Findings recorded in `CLAUDE.md` (gitignored —
  local only). Core conclusions:
  - Z3 stage (`verifier.py`) is near-tautological — `data_size` is unbound, so it's always
    `sat` when `guard > alloc`; `verify_multi_write` is dead code.
  - angr symbolic stage (`symbolic.py`) confirms *reachability*, not exploitability — its
    `data_size` is a fresh BVS not tied to the guarded value.
  - Comparator (`comparator.py`) pairs every alloc const × every guard const per function
    with no data-flow link → the main false-positive source.
  - Empirically: **semgrep 1.176.0 returns 0 alloc findings on the fixtures** → the live
    detection layer is broken on the installed semgrep, not just weak in theory.
- **Designed the rewrite** (long design discussion, conclusions in `CLAUDE.md` "Direction"):
  move detection from "semgrep + regex over decompiled C" to **sink-anchored data-flow over
  Ghidra high-pcode**. Keep a thin Z3 verdict layer. Demote angr to optional tier-2. Drop
  semgrep.
- **Added + verified the enabler in `ghidra-decomp`.** User updated `~/tools/ghidra-decomp`
  to v1.1.0 with a `--pcode` flag (spec written this session:
  `~/tools/ghidra-decomp/HANDOFF_pcode_export.md`). Verified it on the golden function: the
  whole `RTMPDeFragmentDataFrame` bug is recoverable from `*.pcode.json` alone (sink, guard,
  dominance, alloc size). See "Gotchas".
- **Wrote `CLAUDE.md`** (project guide + audit + direction; gitignored), memory files, and
  this handoff.
- **Committed** the pre-existing in-flight angr/symbolic code as a checkpoint before the
  rewrite. Commit: see `git log` (hash printed in terminal summary).

No new source code was written this session — it was audit + design + a verified external
capability (the pcode export, which lives in `ghidra-decomp`, not here).

## What's Blocked / Unfinished

- **The new detection core is NOT built.** Everything above is audit + design + a ready
  input (`--pcode`). The pcode-consuming analyzer does not exist yet.
- **Pre-existing test failures** (6, semgrep-dependent) are unfixed — intentionally, since
  semgrep is being cut. Not a regression from this session.
- **Lint is red** (~63 ruff + 13 files need format) — unfixed; the files are slated for
  replacement, so not worth fixing first.

## Next Steps (priority order)

1. **Build the pcode consumer core** (new module, e.g. `src/sem_boundcheck/pcode/`). Input:
   `*.pcode.json` from `ghidra-decomp --pcode`. Algorithm:
   - find sinks: `calls` whose `callee` ∈ {`memcpy`,`memmove`,`copy_from_user`,`strcpy`,
     `sprintf`,...} + `STORE` ops under a CFG back-edge (loop sinks);
   - backward def-use slice from the sink's length operand (unique output vn → consumers);
   - collect `CBRANCH` guards whose block dominates the sink block (dominance over `blocks`);
   - recover capacity (stack: `locals` extents; heap: alloc CALL size const via data-flow);
   - **link guard expression to length via shared varnodes** (see Gotchas — not a plain
     def-chain walk).
2. **Thin Z3 verdict layer** (~50 lines, one query template): `exists input: guard_passes
   ∧ length > capacity`, bit-vector width + signedness from the opcode (`INT_SLESS` vs
   `INT_LESS`, `SUBPIECE` for truncation). Keep Z3 surface tiny: `BitVec`, expr building,
   `Solver`/`add`/`check`/`model`. Nothing else.
3. Confidence tiers: slice-only candidate → Z3-sat → (later) angr-feasible.
4. Only after 1–3 work: optionally re-add angr as scoped tier-3 path-feasibility, off by
   default.
5. Decide fate of old pipeline: delete `scanner.py`/`verifier.py`/`comparator.py`/`rules/`
   or keep behind a legacy flag during transition.

Generate pcode for the sample to develop against:
```
ghidra-decomp --pcode --include '^RTMPDeFragmentDataFrame$' -o <outdir> \
  /home/witchtape/projects/sem-boundcheck/data/mt_wifi.ko
# full driver: drop --include (slow: 2571 functions)
```

## Gotchas

- **Slicer gotcha (critical):** on the golden case a naive "slice the length operand → find
  the guard" FAILS. The copied length is bare `__n` (vn `v34`); the guard bounds a *sum*
  (`__n + field_0xe01c <= __n_00 + 0x92a`). They relate only through a shared subterm. The
  analyzer must match the guarded expression against the sink length via shared varnodes,
  not assume the guard sits on the length's own def-chain.
- **`CLAUDE.md` is gitignored** here (project convention) — it holds the full audit +
  direction and stays local. Read it; don't expect it in git.
- Tests need `PYTHONPATH=src` and `--rootdir=.` — a bare `pytest` can collect from a second
  clone at `~/tools/sem-boundcheck`.
- `ghidra-decomp` full run is slow (2571 functions, 60s/func timeout); use `--include` when
  developing. The pcode export is behind `--pcode` and is large — keep it gated.
- angr 10.0.6 is installed; `from angr.rustylib import claripy` is correct for 10.x (no
  standalone `claripy`). `unicornlib.so` fails to load → unicorn disabled (warning, slower).
- pcode varnode output ids are unique per function (verified 322/322) → def-use is sound.

## Key Files Modified / Created

- `CLAUDE.md` — created (gitignored): project guide, pipeline audit, rewrite direction.
- `HANDOFF_SESSION1.md` — this file.
- `~/.claude/projects/.../memory/sem-boundcheck-rewrite-direction.md` + `MEMORY.md` —
  created (memory).
- `~/tools/ghidra-decomp/HANDOFF_pcode_export.md` — created (spec for the `--pcode` export,
  now implemented there in v1.1.0).
- Committed as checkpoint (pre-existing, not authored this session): `src/sem_boundcheck/
  symbolic.py`, `address_resolver.py`, `cli.py` (`--symbolic`), `comparator.py`,
  `pyproject.toml` (angr extra), `tests/test_symbolic.py`, `tests/test_address_resolver.py`.

## Test Status

- Full suite (`PYTHONPATH=src pytest tests/ --rootdir=.`): **80 passed, 6 failed, 17
  skipped**.
- The 6 failures are all semgrep-dependent integration tests (`test_integration.py`):
  semgrep 1.176.0 yields 0 alloc findings on the fixtures. Pre-existing, environment/
  version-driven, not a regression. Being obviated by the rewrite.
- Lint: `make lint` FAILS (~63 ruff errors, 13 files need `ruff format`). Unfixed.
