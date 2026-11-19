# Session 4 Handoff — allocator/sink specs, CLI filters, SARIF, parallel detection

## What Was Done

Branch `feat-specs-cli-sarif-parallel` (off `master`). Four independent, additive
improvements. No change to the core detection algorithm; real-target output unchanged.

1. **Argument-aware allocator + sink specs** (reliability — fewer wrong/missed capacities).
   - `allocs.py:ALLOC_SPECS` — added `devm_kmalloc`/`devm_kzalloc` (`{"size":1}`, device at
     arg0), `devm_kcalloc`/`devm_kmalloc_array` (`{"count":1,"size":2}`), `krealloc`
     (`{"size":1}`), `vmalloc_node` (`{"size":0}`), `kvcalloc` (`{"count":0,"size":1}`).
     Without these, `devm_*` hit the generic `max(consts)` fallback and could mis-read the
     device pointer or GFP flags as the capacity.
   - `sinks.py:SINK_SPECS` — added `strscpy` and `strlcat` (both length index 2).
   - Unit tests: `TestAllocSize` (devm size/count at shifted args, krealloc arg1,
     vmalloc_node arg0) and new `TestSinkSpecs` (strscpy/strlcat discovered at arg2).
   - e2e: `pos_devm_kmalloc_cap64` (proves size read from arg1, not device/flags — the
     `_cap64` assertion fails otherwise) and `pos_strscpy_cap16`; stubs + decls in
     `tests/e2e/cases/{sink.h,stubs.c}`; `EXPECT["pos_devm_kmalloc_cap64"]` pins
     heap/high/`devm_kmalloc` link.

2. **CLI candidate filters** (usability). `cli.py` gained `--confidence {high,low}`,
   `--min-gap N`, `--function REGEX`. Applied between `detect()` and `verify_all` (shrinks
   the written `candidates.json` and the Z3 workload). Logic is a pure helper
   `_apply_filters` (unit-tested in `tests/test_cli_sarif.py`).

3. **SARIF 2.1.0 output** (usability). New module `src/sem_boundcheck/sarif.py`:
   `to_sarif(results)` renders the `verify_all` dict as a SARIF log (confirmed candidates →
   `error` results, one rule `guard-capacity-mismatch`, raw fields in `properties`). CLI
   `--sarif` prints it and writes `results.sarif`; precedence over `--json-output`.
   Unit-tested in `tests/test_cli_sarif.py`.

4. **Parallel detection** (efficiency). `detector.py:detect(decomp_dir, jobs=1)` — `jobs=1`
   is the serial loop (library default, keeps e2e/unit callers unchanged); other values fan
   the per-file work over a `ProcessPoolExecutor` (`0`/`None` = one worker per CPU). The
   per-file worker `_detect_file` is module-level (picklable). Final `_dedup_sort` is
   order-independent, so output is identical for any `jobs` — pinned by
   `TestParallelDetect.test_serial_and_parallel_identical`. CLI `--jobs` (default 0 = auto).

Docs: `README.md` (new flags in Usage + corrected results-dir path), `CLAUDE.md` (local)
pipeline/specs/largest-file notes.

## Test Status
- Unit: `PYTHONPATH=src pytest tests/ --rootdir=.` → **62 passed, 22 skipped** (e2e params
  skip on host). ruff check + format clean.
- E2E: `make e2e` → **22 passed** in Docker (was 20; +devm_kmalloc, +strscpy).
- Real driver: `make install && ./check-driver.sh` → **PASS**, both known highs
  (`RTMPGetKeyParameterWithOffset`, `RTMPDeFragmentDataFrame`) still Z3-confirmed high; 41
  confirmed total, shape unchanged. New specs + default parallel did not alter output.
- All source files under the 400-line rule (largest `detector.py` ~297, `allocs.py` ~296).

## What's Blocked / Unfinished
- Branch `feat-specs-cli-sarif-parallel` is **not merged** — left to the user. The small
  `docs-fix-results-path` branch (README results-path fix, session start) also unmerged; its
  fix is re-applied here, so merging this branch supersedes it.
- No remote repo exists → **CI was dropped** from scope (nothing to wire).

## Deferred (unchanged from session 3)
- **Loop sinks** (`STORE` under a CFG back-edge). Confirmed the schema-v7 JSON *does* carry
  `loop_header`/`back_edges` per block (`~/tools/ghidra-decomp/HANDOFF_pcode_export.md`), but
  `model.py` does not load them yet. Needs: load those fields in `model.py`, add loop-sink
  discovery, a guard↔index link (analog of the guard↔length link), and a fixture that
  survives `-O1` (the loop may unroll → inspect the pcode before trusting it).
- **Tighter guard↔length link** — the shared-varnode test is a heuristic; tightening risks
  false negatives. Needs real-target measurement first.

## Next Steps
1. Review + merge `feat-specs-cli-sarif-parallel` into `master`.
2. When a remote repo exists: wire CI (`make test` always; `make e2e` on a Docker+Ghidra
   runner — the e2e image already installs mipsel gcc + Java 21 and mounts host Ghidra).
3. Loop sinks (see Deferred) once a confirmed positive fixture exists.

## Gotchas
- `make e2e` / `check-driver.sh` are the real acceptance gates — run `make e2e` after any
  `src/` or `tests/e2e/` change, and `check-driver.sh` (after `make install`) against the
  external `.ko` for real-target regressions. The host has Docker + Ghidra + ghidra-decomp;
  mipsel gcc comes from the Docker image. Pure-python `pytest` skipping the e2e params is NOT
  acceptance.
- `check-driver.sh` runs the **installed** CLI — `make install` after editing `src/`.
- `--jobs 0` (auto) is the CLI default; `detect()`'s library default stays `jobs=1` so
  tests and `test_e2e.py`'s `detect(decomp)` are serial and deterministic.
