# Session 15 Handoff — Multi-level pointers, multi-compiler e2e, CVE candidates

## What Was Done
- **O-3 closed** — ARM `pos_lower_bound_guard_cap8` verified passing on all 9 arches, removed from skip list (`9fa551c`)
- **6.3 Multi-level pointer resolution** — `resolve_pointer` follows through one LOAD, produces structural keys like `"param_1/a0:4[0x10]"`. 7 unit tests. 1 production file changed (`03fdc65`)
- **4.5 Multi-compiler e2e (minimum + medium)** — `CompilerConfig` abstraction, `BINPROBE_E2E_COMPILERS` env var, `build.sh` accepts `OPT`. Dockerfile adds clang+lld. 5 new MIPS configs: gcc -Os (104/104), gcc -O3 (104/104), clang -O2 (104/104), clang -Os (104/104), gcc -O0 (skipped). (`858b4c3`, `e7ba0ef`)
- **6.7a roadmapped** — Stack memory SSA (STORE/LOAD pair tracking) to unblock gcc -O0 (`ff39820`)
- **3 new CVE candidates** added to ROADMAP: KissFFT CVE-2026-41445, WavPack CVE-2020-35738, HTMLDoc CVE-2022-27114 — all CWE-190 int overflow (`c887fd6`)

## What's Blocked / Unfinished
- **gcc -O0** — CONFIG_SKIP_ALL. Stack spills sever SSA def-use chain. Needs 6.7a (memory SSA, ~2 days)
- **3 new CVEs not built** — roadmapped only. Need checkout, compile, decomp, pin expected findings
- **4.5 maximum tier** — clang -Oz and MSVC not attempted

## Next Steps (priority order)
1. Build KissFFT CVE-2026-41445 — `git clone kissfft && git checkout 8a8e66e^ && make`. Decomp, run binprobe, pin findings. Easiest new CVE.
2. Build WavPack CVE-2020-35738 and HTMLDoc CVE-2022-27114 — same process.
3. 6.7a stack memory SSA — ~2 days, ~160 lines. Unblocks gcc -O0 (91 currently-skipped tests).
4. 6.2 interprocedural backward slice — ~2-3 days. Biggest remaining detection payoff.
5. 4.7 cross-arch CVE testing — cross-compile dnsmasq/pppd/pixman for MIPS/ARM.

## Gotchas
- `make e2e` needs Docker + Ghidra (`GHIDRA_INSTALL_DIR`, default `/usr/share/ghidra`). Both present on this machine.
- Docker image needs rebuild after Dockerfile changes (clang+lld added this session).
- `BINPROBE_E2E_COMPILERS` entries use `:` separator: `label:cc:opt`. Clang entries include `--target=` flag in the cc field (space-separated, word-splits in build.sh).
- The merge commit `b251222` is a `--no-ff` merge of `feat/multi-compiler-e2e` branch.

## Key Files Modified
- `src/binprobe/pcode/analysis/pointers.py` — LOAD follow-through (+10 lines)
- `tests/unit/pcode/test_pcode_model.py` — 5 new resolve_pointer tests
- `tests/unit/pcode/test_pcode_struct_fields.py` — 2 new nested struct gap tests
- `tests/e2e/test_e2e.py` — CompilerConfig refactor, CONFIG_SKIP_ALL
- `tests/e2e/build.sh` — OPT env var
- `tests/Dockerfile.e2e` — clang + lld packages
- `tests/docker-compose.e2e.yml` — 5 MIPS compiler configs
- `ROADMAP.md` — O-3 done, 6.3 done, 4.5 done, 6.7a added, 3 CVE candidates
- `CLAUDE.md` — pointers.py description updated

## Test Status
- **Unit:** 470 passed, 0 failed
- **E2e:** 1258 passed, 214 skipped (110 RISC-V + 104 gcc-O0), 0 failed
- **CVE:** 12 integrated (8 PASS + 1 partial + 1 xfail + 2 skipped), 3 new candidates roadmapped
