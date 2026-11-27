# Session 12 Handoff — CWE-190 checker + multi-arch e2e

## What Was Done

### CWE-190 integer overflow checker (on master)
- `33c5588` feat: CWE-190 integer overflow checker + 3 CVE ground truth entries
- `1009037` docs: update CLAUDE.md, README, ROADMAP
- `dba782e` feat: P-3 x86-64 e2e testing
- 6th detection strategy: proves multiplication/addition in allocator size args wraps
- Handles var*const, var+const, var<<const, and both-variable multiplication
- SARIF rule `integer-overflow-alloc` (CWE-190), `--checker int-overflow` CLI flag
- 34 unit tests in `test_int_overflow.py` + `test_int_overflow_parts.py`
- 5 e2e cases in `allocs/int_overflow.c`
- Shared helpers extracted to `pcode/solving/helpers.py`

### CVE ground truth (on master)
- CVE-2014-9766 (pixman) **PASS** — both-variable `height * stride` int overflow
- CVE-2026-102805 (stb_image_write) **PASS** — `(x*n+1)*y` allocation wrap
- CVE-2015-5297 (pixman) xfail — pointer wrap, different bug class
- SHA-256 hash verification on all 12 CVE binaries

### Multi-arch e2e (on feat/cross-arch-e2e, 11 commits)
- 6 architectures: MIPS LE/BE, ARM, ARM64, x86-64, i686
- 104 tests × 6 arches = 624 runs, all pass, zero ARCH_SKIP entries
- Fixed chain_liveness for cross-arch buffer matching (varnode-identity, highvar, negative offsets)
- Fixed cmd_injection `_same_buffer` for x86-64 PTRSUB stack addressing
- Fixed cmd_injection param classification for i686 stack-passed args
- Fixed `_is_stack_dest` to exclude i686 positive-offset stack params
- Docker + docker-compose updated with all 6 cross-compilers

## What's Blocked / Unfinished
- **feat/cross-arch-e2e not merged to master** — 11 commits ahead
- **CVE-2020-8597 eap_request** — xfail, Ghidra `rhostname[256]` has stack_offset=None
- **CVE-2020-12653/12654** — xfail, blocked on Ghidra struct type inference
- **CVE-2015-5297** — xfail, different bug class (pointer wrap, not CWE-190)
- **Cross-arch CVE testing** — CVE binaries are single-arch; roadmap item 4.7 for cross-compiling userspace CVEs

## Next Steps (priority order)
1. Merge `feat/cross-arch-e2e` to master (or squash-merge)
2. Cross-compile easy CVEs for MIPS/ARM: dnsmasq, pppd, pixman, stb_image_write
3. Investigate CVE-2020-8597 eap_request: why does Ghidra report stack_offset=None for rhostname[256]?
4. CWE-789 (excessive allocation) — same engine as CWE-190, inverse direction

## Gotchas
- Docker `make e2e` needed for full 6-arch run; host has only x86-64 compiler
- `feat/cross-arch-e2e` branch diverged from master after the docs commit; merge cleanly
- i686 pcode marks ALL stack items (params + locals) as `storage.kind=stack`; distinguish by stack_offset sign (positive = param, negative = local)
- ARM 32-bit pcode returns large unsigned offsets for stack-relative addresses (32-bit unsigned wrap of negative displacement)

## Key Files Modified

**New files:**
- `src/binprobe/pcode/solving/int_overflow.py` (399 lines)
- `src/binprobe/pcode/solving/helpers.py` (52 lines)
- `src/binprobe/pcode/checkers/int_overflow.py` (18 lines)
- `tests/unit/solving/test_int_overflow.py` (231 lines)
- `tests/unit/solving/test_int_overflow_parts.py` (246 lines)
- `tests/e2e/cases/allocs/int_overflow.c` (53 lines)
- `tests/e2e/cve/CVE-2014-9766/` (libpixman.so + cve.toml)
- `tests/e2e/cve/CVE-2015-5297/` (libpixman.so + cve.toml)
- `tests/e2e/cve/CVE-2026-102805/` (libstbiw.so + cve.toml)

**Modified:**
- `src/binprobe/pcode/checkers/__init__.py` — IntOverflowChecker registration
- `src/binprobe/pcode/solving/chain_liveness.py` — cross-arch buffer matching
- `src/binprobe/pcode/solving/cmd_injection.py` — `_same_buffer`, param classification
- `src/binprobe/pcode/analysis/capacity.py` — i686 stack param exclusion
- `src/binprobe/verifier.py` — int_overflow branch
- `src/binprobe/sarif.py` — CWE-190 rule
- `tests/e2e/test_e2e.py` — 6-arch defaults, ARCH_SKIP cleanup
- `tests/e2e/test_cve.py` — SHA-256 verification, int_overflow model
- `tests/e2e/cases/negatives/negatives.c` — guard-before-alloc fixes
- `tests/Dockerfile.e2e` — 6 cross-compilers
- `tests/docker-compose.e2e.yml` — 6-arch env var
- `CLAUDE.md`, `README.md`, `ROADMAP.md` — updated for CWE-190, 6 arches, 12 CVEs

## Test Status
- **448 unit tests** — all pass
- **636 e2e + CVE tests** (Docker) — 636 pass, 4 skip (CVE xfails only)
- **624 authored e2e** — 104 tests × 6 arches, all pass, zero skips
- **9 CVE PASS** + 1 xfail + 2 skipped (pre-existing)
