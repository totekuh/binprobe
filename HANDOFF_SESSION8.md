# Session 8 Handoff — --gdt/--struct-map passthrough, CVE DWARF rebuild, Phase 4.4

## What Was Done

**Production code:**
- `6fc5638` feat: wire --gdt and --struct-map passthrough to ghidra-decomp
  - `cache.py`: always passes `--struct-map`; accepts `gdt` param, passes `--gdt PATH`;
    records gdt in manifest for cache invalidation on mismatch
  - `cli/__init__.py`: new `--gdt` option on scan command
  - `cli/scan.py`: threads gdt to cache layer, validates file exists
  - `pyproject.toml`: bump ghidra-decomp dep from >=1.3.0 to >=1.4.2
  - `Dockerfile.e2e`: bump ghidra-decomp to >=1.4.2

**CVE DWARF rebuild:**
- `41f8ad8` test: rebuild CVE kernel modules with CONFIG_DEBUG_INFO=y
  - `Dockerfile.kernel-build` + `build-kernel-modules.sh`: Docker-based kernel module
    compilation from vulnerable source (v5.5 mwifiex, v5.7 bluetooth)
  - mwifiex.ko: 534KB → 13.3MB (with .debug_info)
  - bluetooth.ko: 866KB → 9.6MB (with .debug_info)
  - **Result:** DWARF types now in struct_map, but all 3 CVE functions still not detected.
    Scanner finds many OTHER overflows in both modules but misses the specific CVE functions.
    xfail reasons updated. Root cause: capacity recovery gap for these specific functions,
    not a type-info problem.

**Phase 4.4 — structural e2e patterns:**
- `cdf3d3f` test: 8 new structural e2e test functions
  - Multi-sink: two sinks in one function (pos + neg)
  - Multi-alloc: two allocations, different sizes (pos + neg)
  - Nested control flow: nested if, switch case (pos + neg)
  - All 185 e2e tests pass (MIPS + ARM)

**Documentation:**
- CLAUDE.md updated: --struct-map/--gdt in pipeline, structural.c in case list,
  test_cache_gdt.py in test index, updated CVE xfail reasons, line counts

## What's Blocked / Unfinished

**3 CVE xfails (12653, 12654, 24490):**
- Rebuilt with CONFIG_DEBUG_INFO=y — Ghidra reads DWARF types, struct_map populated
- Scanner finds many overflows in both modules but misses specific CVE functions
- Root cause unclear: needs pcode investigation of `mwifiex_cmd_append_vsie_tlv` and
  `process_adv_report` to understand why capacity recovery fails for these functions
  despite type info being available
- Possibly: the memcpy is inlined (no CALL sink), and unguarded_stores checker
  can't recover capacity for the specific struct-field destinations

**ghidra-decomp 1.5.2 not on PyPI:**
- Per-directory gcc -E batching landed in local ghidra-decomp but not published
- binprobe dep is >=1.4.2 (latest on PyPI) — bump to >=1.5.2 after publishing

## Next Steps (priority order)

1. **Investigate CVE pcode shapes** — decompile mwifiex.ko locally, inspect
   `mwifiex_cmd_append_vsie_tlv.pcode.json`. Check: does the function have a memcpy
   CALL or only STOREs? If STOREs, does `check_unguarded_stores` fire? If not, what
   does `_recover_capacity` return? This determines whether the fix is in capacity
   recovery, offset matching thresholds, or the checker itself.

2. **Publish ghidra-decomp 1.5.2** — commit changes in ~/tools/ghidra-decomp, push,
   let CI publish to PyPI. Then bump binprobe dep to >=1.5.2.

3. **Phase 4.5** — multi-compiler e2e (gcc + clang). Different pcode shapes.

4. **Phase 6.1** — CWE-190 integer overflow checker. Next detection feature.

## Gotchas

- **Large binary files:** mwifiex.ko is 13.3MB, bluetooth.ko is 9.6MB (DWARF debug info).
  Total ~37MB of .ko in git. Consider git LFS if repo size becomes an issue.
- **Dockerfile.e2e ghidra-decomp version:** bumped to >=1.4.2 to get --struct-map.
  Docker image cache needs rebuild (`docker compose build --no-cache`).
- **Signed guard wrap in e2e negatives:** `long` params produce signed comparisons.
  Negatives must use `unsigned long` for length params to avoid false positives from
  signed guard wrap (which is a real vulnerability, not a false positive).
- **Never push without asking.** Feedback saved in `feedback-no-push.md`.

## Key Files Modified

**New files:**
- `tests/e2e/cases/structural/structural.c` (89 lines)
- `tests/unit/cli/test_cache_gdt.py` (121 lines)
- `tests/e2e/cve/Dockerfile.kernel-build`
- `tests/e2e/cve/build-kernel-modules.sh`

**Modified:**
- `src/binprobe/cache.py` — gdt param, --struct-map, manifest gdt field (184 lines)
- `src/binprobe/cli/__init__.py` — --gdt option (131 lines)
- `src/binprobe/cli/scan.py` — gdt threading + validation (193 lines)
- `pyproject.toml` — ghidra-decomp >=1.4.2
- `tests/Dockerfile.e2e` — ghidra-decomp >=1.4.2
- `tests/unit/cli/test_cache.py` — split out gdt tests (364 lines)
- `tests/e2e/cve/CVE-2020-12653/mwifiex.ko` — DWARF rebuild
- `tests/e2e/cve/CVE-2020-12654/mwifiex.ko` — DWARF rebuild
- `tests/e2e/cve/CVE-2020-24490/bluetooth.ko` — DWARF rebuild
- `tests/e2e/cve/CVE-2020-*/cve.toml` — updated xfail reasons
- `CLAUDE.md` — pipeline, test index, CVE status, line counts

## Test Status

- **380 unit tests** — all pass
- **185 e2e tests** — 185 pass, 4 skip (ARM lower_bound_guard + 3 CVE xfails)
- **8 CVE cases** — 5 PASS, 3 skipped (rebuilt with DWARF, still not detected)
- **Lint/format/mypy** — all clean
