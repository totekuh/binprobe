# Session 2 Handoff — Docker e2e suite + allocator precision, no driver in repo

## What Was Done
- **Commit `e156e3f`** (branch `e2e-test-suite`, off `master`): all work below.
- Detector precision (`src/sem_boundcheck/pcode/`):
  - `allocs.py` — `ALLOC_SPECS`: allocation size read by argument position for known public
    allocators (`__kmalloc(size,flags)` → arg0, `kcalloc` → count*size, `posix_memalign` →
    arg2, page allocators skipped); unknown `*alloc*` wrappers use the lone plausible const.
    Fixes the GFP-flags-as-capacity false positive (old `RTMPIoctlGSTAINFO` FP).
  - `allocs.py` — generic out-param allocator linking (void-return allocator whose buffer
    write is a Ghidra `INDIRECT` at the call addr reaching the dest slice → high confidence);
    stack-extent fallback no longer applied to a heap-return (`CALL@`) dest.
  - `detector.py` — exclusive `<K` admits `K-1`, so `< capacity+1` is a safe fit (removed
    off-by-one FPs); `gap` uses the effective max.
  - `pointers.py` — comment documenting the stack-offset sign-extension limit.
- Tests, with **zero driver artifact in the repo**:
  - Deleted all vendored `mt_wifi.ko` fixtures and `tests/test_integration.py`.
  - `tests/test_pcode.py` rewritten pure-python synthetic (in-memory `Func` via `mkfunc`).
  - `tests/test_cache.py` de-vendored.
  - New Docker e2e suite `tests/e2e/`: `cases/cases.c` (+`stubs.c`, `sink.h`) authored
    `pos_*`/`neg_*` cases, `build.sh`, `test_e2e.py`; `Dockerfile.e2e`,
    `docker-compose.e2e.yml`; `make e2e` target; `.gitignore` for build artifacts.
- `check-driver.sh` — untracked (gitignored) manual acceptance check against the external
  `.ko`; asserts the two known highs stay Z3-confirmed. Verified PASS this session.
- Docs: CLAUDE.md (capacity tiers, testing, commands), README (Testing section), both memory
  files + `MEMORY.md` index updated.

## What's Blocked / Unfinished
- No CI. `make e2e` runs only when invoked (needs Docker + host Ghidra, Java 21+).
- Loop / `STORE`-under-back-edge sinks still deferred (no confirmed positive case yet).
- `posix_memalign` out-param confirms via the low single-alloc fallback, not the out-param
  tier (it returns int, so it is not detected as a void out-param allocator). The dedicated
  `pos_outparam_void_cap64` case (via generic `alloc_buf`) covers the out-param path at high
  confidence. Not a bug, just a coverage note.
- Branch `e2e-test-suite` is **not merged and not pushed** — left to the user.

## Next Steps (priority order)
1. Review and merge: `git checkout master && git merge --ff-only e2e-test-suite` (or open a PR).
2. Optional: wire CI to run `make test` always and `make e2e` on a runner that has Docker +
   Ghidra (mount or install Ghidra; set `GHIDRA_INSTALL_DIR`, Java 21+).
3. Optional: add a confirmed loop-sink positive case to `tests/e2e/cases/cases.c` and
   implement `STORE`-under-back-edge detection.

## Gotchas
- `make e2e` mounts the host Ghidra read-only from `GHIDRA_INSTALL_DIR` (default
  `/usr/share/ghidra`); the image bakes JDK 21 (Ghidra 12.x needs Java ≥ 21). First run
  builds the image (apt + pip).
- e2e cases are compiled as a **shared object** with sinks/allocators defined locally in
  `stubs.c` — a PIC `.so` otherwise collapses imported libc calls into a single
  `_MIPS_STUBS_` block and loses the callee name. Keep new sinks/allocators defined in
  `stubs.c`.
- The compiler lowers `<= K` to `< K+1`, so e2e names pin only capacity (`_cap<N>`), never
  the raw guard constant.
- Default `pytest tests/` skips `tests/e2e` unless `SEMBC_E2E=1` **and** `mipsel-linux-gnu-gcc`
  + `ghidra-decomp` are on PATH.
- `check-driver.sh` is gitignored on purpose; it is the only thing that touches the real
  driver and must never be committed.

## Key Files Modified
- `src/sem_boundcheck/pcode/allocs.py`, `detector.py`, `pointers.py`
- `tests/test_pcode.py` (rewritten), `tests/test_cache.py`, removed `tests/test_integration.py`
- removed `tests/fixtures/` (all vendored driver dumps)
- new: `tests/e2e/{build.sh,test_e2e.py,cases/{cases.c,stubs.c,sink.h}}`, `Dockerfile.e2e`,
  `docker-compose.e2e.yml`, `check-driver.sh` (untracked)
- `Makefile`, `.gitignore`, `README.md`, `CLAUDE.md`

## Test Status
- Unit: `PYTHONPATH=src pytest tests/ --rootdir=.` → **47 passed, 13 skipped** (e2e skipped on
  host). ruff check + format clean.
- E2E: `make e2e` → **13 passed** in Docker.
- Manual: `./check-driver.sh` → PASS (both expected highs confirmed on the real driver).
- No known failures.
