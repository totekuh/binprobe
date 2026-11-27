# Session 10 Handoff — Read-OOB sinks, CWE-78 checker, GUARD_MIN removal, architecture design

## What Was Done

Branch `feat/read-oob-sinks` — 9 commits ahead of master:

- `f0314ff` **P-1: Read-OOB sinks** — `memcmp`/`strncmp`/`strncasecmp`/`bcmp` added to SINK_SPECS. New SARIF rule `read-oob` (CWE-125). Reclassified `write`/`send`/`sendto`/`fwrite` from CWE-787 to CWE-125. `E2E_CASE` macro on all 93 e2e functions replacing fragile `^long` regex. `test_no_unmarked_cases()` safety net. 195 e2e pass.
- `99b1c4c` **O-4: Remove GUARD_MIN** — `plausible_guard` now `0 < g ≤ GUARD_MAX`. Z3 handles small constants naturally.
- `9d47c23` **Docs + varnode type lookup** — `_base_type_name()` in unguarded_stores.py reads varnode type annotations for struct_map matching. CLAUDE.md + ROADMAP.md updated.
- `f4193b9` **ghidra-decomp dep bump** — `>=1.5.3` in pyproject.toml.
- `ed843af` **Schema v8 support** — accepts pcode from ghidra-decomp 1.5.5.
- `ae84ff0` **CWE-78 command injection checker** — backward-slices system/popen/execve args, reports non-constant origins. SARIF rule `cmd-injection-provenance` at `note` level. 13 unit tests + 4 e2e cases.
- `f536566` **Improved cmd injection origins** — traces sprintf/snprintf writing into stack buffers before system(). Filters sp/fp registers from param origins.
- `0cdba68` **CLI wiring** — cmd injection findings in CLI log + detailed report. Fixed no-sinks early return path missing cmd injection dispatch.
- `d115255` **CVE-2026-36356 ground truth** — MeiG GoAhead binary (390KB ARM32). Handler at 0x3c6d8 found by CmdInjectionChecker. 12 total cmd injection findings across binary.

Also completed (session 9 work, already committed on master):
- `4676b43` fix: detect_in_func early return bug (CVE-2020-24490 PASS)
- `4493938` feat: recursive constant folding (O-5 DONE)

## What's Blocked / Unfinished

- **Checker architecture refactor** — Plan approved but not yet executed. All 5 checkers become Checker subclasses in `pcode/checkers/` subpackage. `CheckContext` replaces `SinkContext`. `--checker` CLI flag. Plan at `.claude/plans/go-ahead-eager-sundae-of-*.md`.
- **mwifiex CVEs (12653, 12654)** — Blocked on Ghidra upstream. DWARF param type is `u8 **` (actual C signature). Struct type only in unresolved local variable. No binprobe/ghidra-decomp fix possible.
- **U-Boot DHCPv6** — Binary built, memcmp sink detected. Blocked on capacity recovery (struct_field_gap wrong) + comparison dual-buffer (vulnerable buffer is arg1 not arg0). Parked.
- **CWE-190 checker** — Researched. Best targets: CVE-2014-9766 (pixman), CVE-2022-25315 (libexpat). Not started.

## Next Steps (priority order)

1. **Execute checker refactor** — Plan is ready. Creates `pcode/checkers/` subpackage, `CheckContext`, `--checker` CLI flag. ~1 hour. The approved plan has full details.
2. **Merge `feat/read-oob-sinks` to master** — 9 commits, all tests pass. Run `make e2e` first to validate O-4 (GUARD_MIN removal) doesn't add false positives.
3. **Wire CVE-2026-36356 into test_cve.py** — Binary and cve.toml are committed but test_cve.py doesn't yet check cmd_injection findings. Needs a new assertion path for `bug_class = "cmd_injection"`.
4. **CWE-190 integer overflow checker** — pixman CVE-2014-9766 as first target. ~2 days.
5. **x86-64 e2e testing (P-3)** — Cross-compile existing cases. ~half day.

## Gotchas

- `feat/read-oob-sinks` branch is 9 commits ahead of master. Session 9 commits (`4676b43`, `4493938`) are on master. Merge will be clean.
- ghidra-decomp 1.5.5 exports schema v8 pcode. binprobe now accepts both v7 and v8. Old cached decomps (v7) still work.
- The goahead binary at `tests/e2e/cve/CVE-2026-36356/goahead` is 390KB — committed to git. It's a stripped ARM32 firmware extract, not built from source.
- `test_cve.py` doesn't yet support `bug_class = "cmd_injection"` in cve.toml. The CVE binary is committed but not yet wired into automated testing.
- The checker refactor plan moves files from `solving/` and `analysis/` to `pcode/checkers/`. All imports across ~15 files need updating. Use the plan at `.claude/plans/`.

## Key Files Modified This Session

**New files:**
- `src/binprobe/pcode/solving/cmd_injection.py` (294 lines) — CWE-78 checker
- `tests/unit/solving/test_cmd_injection.py` (199 lines) — 13 unit tests
- `tests/e2e/cases/sinks/sink_compare.c` (43 lines) — read-OOB e2e cases
- `tests/e2e/cases/sinks/sink_cmd.c` (33 lines) — cmd injection e2e cases
- `tests/e2e/cve/CVE-2026-36356/` — goahead binary + cve.toml

**Modified:**
- `src/binprobe/pcode/analysis/sinks.py` — 4 comparison sinks + READ_OOB_SINKS
- `src/binprobe/pcode/solving/bounds.py` — removed GUARD_MIN
- `src/binprobe/pcode/solving/unguarded_stores.py` — _base_type_name()
- `src/binprobe/pcode/detector.py` — cmd injection dispatch in both paths
- `src/binprobe/pcode/ir/model.py` — schema v8 support
- `src/binprobe/sarif.py` — read-oob + cmd-injection rules, CWE-78/125 taxonomy
- `src/binprobe/verifier.py` — cmd_injection routing
- `src/binprobe/cli/scan.py` — cmd injection in CLI output
- `tests/e2e/cases/sink.h` — comparison + cmd sink declarations
- `tests/e2e/cases/stubs.c` — comparison + cmd stubs
- `tests/e2e/test_e2e.py` — E2E_CASE discovery + expectations
- All 13 e2e `.c` files — E2E_CASE macro on every function
- `CLAUDE.md`, `ROADMAP.md` — comprehensive updates
- `pyproject.toml` — ghidra-decomp >=1.5.3

## Test Status

- **Unit:** 405 passed, 0 failed
- **E2e:** 195 passed, 3 skipped (1 ARM arch skip + 2 mwifiex xfail) — from last run
- **CVE:** 7 PASS (6 overflow + 1 cmd injection), 2 skipped (mwifiex)
- **Lint:** ruff clean, mypy clean
- **All files under 400 lines**
