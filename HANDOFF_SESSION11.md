# Session 11 Handoff — Z3 chain liveness validation, v0.4.0 release

## What Was Done
- **Z3 chain liveness validation** (`solving/chain_liveness.py`, 164 lines) — verifies
  tainted data survives from sprintf/snprintf to system/popen. Pure QF_BV offset-range
  constraints. Collects intervening STORE ops and buffer-writing CALLs. UNSAT = chain dead,
  finding dropped. Always-on. Commit `a1f8995`.
- **Integration into cmd_injection.py** — `_find_buffer_writers` and `_find_fmt_calls` now
  return `(origins, writer_info)`. `_classify_origins` returns 3-tuple. `check_cmd_injection`
  calls `check_chain_liveness` before building candidate. Commit `a1f8995`.
- **6 unit tests** in `test_chain_liveness.py` (no writes, full memset kill, partial store
  survives, second sprintf kills, different buffer ignored, store outside range).
- **3 integration tests** in `test_cmd_injection.py` (chain killed, chain live, partial
  overwrite kept).
- **2 e2e cases** in `sink_cmd.c` (`neg_cmd_chain_killed`, `pos_cmd_chain_partial`).
- **Documentation update** — CLAUDE.md (5 detection strategies, pcode/checkers/ subpackage,
  cmd_injection + chain_liveness, SARIF rules, --checker flag, CVE-2026-36356, test index).
  ROADMAP.md (6.9 CWE-78 DONE, session 11 log, competitive table). README.md (cmd injection
  capability, 7 CVEs, --checker flag, ghidra-decomp v1.5.3+).
- **Version bump to 0.4.0** — commit `e7d9801`.
- **GitHub release v0.4.0** — https://github.com/totekuh/binprobe/releases/tag/v0.4.0
- **Merged feat/read-oob-sinks to master** — fast-forward, 31 commits, 56 files.

## What's Blocked / Unfinished
- **CVE-2026-36356 not wired into test_cve.py** — binary + cve.toml committed but
  `test_cve.py` doesn't assert `bug_class = "cmd_injection"` yet.
- **mwifiex CVEs** (12653, 12654) — blocked on Ghidra type inference for LOAD-based
  pointer bases. No binprobe/ghidra-decomp fix possible.
- **E2E validation** — `make e2e` not run this session (needs Docker + Ghidra). New e2e
  cases (`neg_cmd_chain_killed`, `pos_cmd_chain_partial`) untested on real pcode.

## Next Steps (priority order)
1. Wire CVE-2026-36356 into `test_cve.py` — add cmd injection assertion path (~1 hour)
2. Run `make e2e` to validate new e2e cases on real MIPS pcode
3. P-3: x86-64 e2e testing (~half day) — `build.sh` + `docker-compose.e2e.yml`
4. P-2: CWE-190 integer overflow checker (~2 days) — pixman/libexpat CVE targets ready
5. Multi-level pointer resolution (~1 day) — `resolve_pointer` follow one LOAD

## Gotchas
- `chain_liveness.py` uses `resolve_pointer` for buffer base identity — if Ghidra's
  pcode shapes differ across architectures for the same C code, the base key may not match.
  E2E on MIPS will tell.
- `_find_buffer_writers` returns `writer_info` only for stack-buffer paths (is_stack_buf).
  Direct param/call_return origins skip chain liveness (no buffer writer to validate).
- Z3 Solver timeout set to 2000ms in `check_chain_liveness`. If pathological functions
  hit this, findings are kept (conservative).

## Key Files Modified
- `src/binprobe/pcode/solving/chain_liveness.py` — NEW (164 lines)
- `src/binprobe/pcode/solving/cmd_injection.py` — 294→324 lines
- `tests/unit/solving/test_chain_liveness.py` — NEW (127 lines)
- `tests/unit/solving/test_cmd_injection.py` — 199→271 lines
- `tests/e2e/cases/sinks/sink_cmd.c` — 34→55 lines
- `tests/e2e/test_e2e.py` — +1 EXPECT entry
- `CLAUDE.md` — 5 strategies, checkers subpackage, cmd injection docs
- `README.md` — cmd injection, 7 CVEs, --checker, ghidra-decomp 1.5.3
- `ROADMAP.md` — 6.9 DONE, session 11 log, competitive table
- `src/binprobe/__init__.py` — 0.3.0→0.4.0

## Test Status
- 414 unit tests, all passing
- Lint clean (ruff check + ruff format)
- E2E not run this session (Docker required)
- 7 CVE PASS + 2 skipped
