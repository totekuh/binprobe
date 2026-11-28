# Session 13 Handoff — Doc audit, 9-arch e2e, CWE-789 attempted and reverted

## What Was Done

### Documentation audit + fixes
- Audited HANDOFF_SESSION12.md, README.md, CLAUDE.md, docs/ against actual code
- Fixed 8 discrepancies: stale version, missing checker in help, wrong arch/CVE counts
- Deleted stale `HANDOFF_SESSION12.md` (branch was already merged)
- Commits: `99bf4d5` docs fix, `1feb505` arch expansion (both pushed)

### Three new e2e architectures (roadmap 4.6 complete)
- PowerPC 32 BE (`powerpc-linux-gnu-gcc`): 102/104 pass, 2 ARCH_SKIP
- MIPS64 LE (`mips64el-linux-gnuabi64-gcc`): 104/104 pass, zero issues
- RISC-V 64 LE (`riscv64-linux-gnu-gcc`): all skipped (Ghidra `FUN_ram_*` naming)
- Production fix: GOT/PLT callee name normalization in `model.py` — PowerPC PIC32
  `.so` files produce `00008000.got2.plt_pic32.pread` callee names; regex strips
  prefix at pcode load time
- Register support: `r1` for PowerPC SP, 64-bit register variants for MIPS64/RISC-V
- Result: 842 passed, 110 skipped, 0 failed across 9 architectures

### CWE-789 checker — prototyped and reverted
- Built full checker (`excessive_alloc.py`), wired into pipeline, 8 unit tests, e2e cases
- Identified fundamental problem: "variable size, no upper bound" fires on most
  `malloc(param)` calls. Without interprocedural taint, can't distinguish
  attacker-controlled from caller-validated sizes in stripped binaries.
  Low signal compared to the other 6 checkers.
- Decision: reverted entirely. Marked as ABANDONED in ROADMAP.md.
  Revisit only with interprocedural taint tracking.

## What's Blocked / Unfinished
- RISC-V e2e: blocked on Ghidra not resolving function names in `.so` files
- CWE-789: abandoned (needs interprocedural taint, different paradigm)
- E2e not rerun after final revert (stubs discarded, should be clean)

## Next Steps (priority order)
1. Run `make e2e` to confirm clean after CWE-789 revert (cache may need clearing)
2. Cross-arch CVE testing (roadmap 4.7) — dnsmasq/pppd/pixman for MIPS/ARM
3. Multi-compiler e2e (roadmap 4.5) — clang -O2, gcc -O0, gcc -Os
4. Interprocedural backward slice (roadmap 6.2) — follow CALL returns for guard constants

## Gotchas
- `make e2e` with fresh cache takes ~30 min (9 arches × full Ghidra decomp)
- PowerPC ARCH_SKIP: `pos_stack_overflow_cap128` (stack local capacity),
  `neg_cmd_chain_killed` (chain liveness pcode shape)
- RISC-V `_ARCH_SKIP_ALL` skips entire arch — remove when Ghidra fixes naming

## Key Files Modified
- `src/binprobe/pcode/ir/model.py` — GOT/PLT callee normalization (`_normalize_callee`)
- `src/binprobe/pcode/analysis/capacity.py` — `r1` in `_SP_REGISTERS`
- `src/binprobe/pcode/solving/cmd_injection.py` — PowerPC/64-bit register sets
- `tests/Dockerfile.e2e` — 6 new cross-compiler packages
- `tests/docker-compose.e2e.yml` — 9-arch `BINPROBE_E2E_ARCHS`
- `tests/e2e/test_e2e.py` — `_ARCH_SKIP_ALL`, PowerPC ARCH_SKIP entries

## Test Status
- Unit: 448 passed (unchanged from pre-session baseline)
- E2e: 842 passed, 110 skipped, 0 failed (9 arches, last confirmed run)
- CVE: 12 integrated, 8 PASS + 1 partial + 1 xfail + 2 skipped
