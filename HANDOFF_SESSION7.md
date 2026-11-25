# Session 7 Handoff — struct_field_capacity x86-64, CVE-2015-1863, 6.6a core

## What Was Done

**Production code:**
- `51e036f` struct_field_capacity rewrite — uses resolve_pointer for INT_ADD/CALL bases/phi nodes (51 lines, was 91)
- `82e7ce1` stack local capacity fix — sign-extend 32-bit unsigned offsets on MIPS/ARM (`_sign_extend`, `_ptr_width`)
- `95016b0` 6.6a core — new `struct_map.py` (loader + offset fingerprinting) + `unguarded_stores.py` (STORE-based unguarded copy detector) + detector integration
- `f6b1fbd` struct_map.py fix for union fields missing offset key
- `6fb3110` CI fix — GITHUB_TOKEN for Ghidra release API

**CVE fixtures:**
- `8d8606c` CVE-2015-1863 wpa_supplicant — 5th PASS (unguarded memcpy, struct field gap 884..920 on CALL return base)
- `60ca8da` CVE-2020-24490 BleedingTooth — xfail (gcc inlines memcpy)

**E2E coverage:**
- `dfcbca3` Phase 4.1 done — signed guard + sprintf negatives (2 new test functions)
- `67b27dc` Phase 4.3 marked done — all items existed since session 5
- `82e7ce1` Phase 4.2 done — `pos_stack_overflow_cap128` PASS on MIPS+ARM

**Version:** 0.3.0 release (`12a9362`), GitHub release created

**ghidra-decomp handoffs:**
- `~/tools/ghidra-decomp/HANDOFF_struct_map.md`
- `~/tools/ghidra-decomp/HANDOFF_kernel_gdt.md`
- `~/tools/ghidra-decomp/HANDOFF_struct_map_dump_all.md`
- `~/tools/ghidra-decomp/HANDOFF_gdt_driver_headers.md`

## What's Blocked / Unfinished

**6.6a CVE flips (3 CVEs still xfail):**
- `unguarded_stores.py` and `struct_map.py` are implemented and unit-tested (22 tests)
- Blocked on capacity recovery for real kernel .ko binaries:
  - **mwifiex (12653/12654):** `mwifiex_private` not in GDT — driver headers excluded because `gcc -E` tree-wide fallback failed on KVM relative include. ghidra-decomp needs to handle `#include "lapic.h"` gracefully or exclude problematic dirs.
  - **BleedingTooth (24490):** `hci_dev` IS in GDT (3042 structs) but `process_adv_report` pcode offsets don't match cleanly after function inlining. Type inference fails (2/15 offset matches, below 40% threshold).
- **Fastest path to unlock:** rebuild test .ko binaries with `CONFIG_DEBUG_INFO=y` so DWARF provides types directly.

**ghidra-decomp pending:**
- `--build-kernel-gdt` tree-wide header scan falls back to include/-only when any header fails `gcc -E`. Needs per-file error tolerance (skip bad headers, keep good ones).
- `--struct-map` dump-all fix landed in 1.5.0 ✓

## Next Steps (priority order)

1. **Rebuild mwifiex.ko + bluetooth.ko with `CONFIG_DEBUG_INFO=y`** — fastest path to 8 CVE PASS. Docker build with debug info, re-decomp with `--struct-map`, verify struct_map has fields, run detection, flip xfails.

2. **Fix ghidra-decomp tree header fallback** — per-file error tolerance in `gcc -E` for `--build-kernel-gdt`. Excludes broken headers (KVM, etc.) while keeping driver headers.

3. **Wire `--gdt` and `--struct-map` passthrough in binprobe cache.py + cli** — currently only detector.py loads struct_map from decomp dir. Need CLI `--gdt PATH` option passed through to ghidra-decomp.

4. **Phase 4.4** (structural patterns: multi-sink, multi-alloc, nested control flow) — e2e test coverage, no production code.

5. **Bump ghidra-decomp dep to >=1.5.0** in pyproject.toml + uv.lock

## Gotchas

- **pipx vs uv ghidra-decomp versions:** pipx has 1.5.0 (latest), uv venv has 1.3.0. Run `uv lock --upgrade-package ghidra-decomp && uv sync` after bumping pyproject.toml.
- **Decomp cache invalidation:** changing ghidra-decomp version or adding `--struct-map` changes the output. Clear `.cache/binprobe/<hash>/` for the affected binaries or use `--force-decomp`.
- **BleedingTooth:** `store_pending_adv_report` is inlined into `process_adv_report` in the .ko. The function name in cve.toml is `process_adv_report`, not `store_pending_adv_report`.
- **Docker UID:** `env UID=$(id -u)` required for Docker compose (bash `UID` is readonly).
- **Never push without asking.** Feedback saved in `feedback-no-push.md`.

## Key Files Modified

**New files:**
- `src/binprobe/pcode/analysis/struct_map.py` (113 lines)
- `src/binprobe/pcode/solving/unguarded_stores.py` (240 lines)
- `tests/unit/pcode/test_struct_map.py` (97 lines)
- `tests/unit/solving/test_unguarded_stores.py` (153 lines)
- `tests/e2e/cve/CVE-2015-1863/` (binary + cve.toml)
- `tests/e2e/cve/CVE-2020-24490/` (binary + cve.toml)

**Modified:**
- `src/binprobe/pcode/analysis/struct_fields.py` — rewritten to use resolve_pointer (51 lines)
- `src/binprobe/pcode/analysis/capacity.py` — sign-extend fix for 32-bit (335 lines)
- `src/binprobe/pcode/detector.py` — struct_map loading + unguarded_stores call (267 lines)
- `tests/unit/pcode/test_pcode_struct_fields.py` — 5 new tests (235 lines)
- `tests/unit/pcode/test_pcode_stack_local.py` — 2 new tests (175 lines)
- `tests/e2e/cases/negatives/negatives.c` — 2 new negatives
- `tests/e2e/cases/guards/guard_basic.c` — pos_stack_overflow_cap128
- `.github/workflows/ci.yml` — GITHUB_TOKEN for Ghidra API

## Test Status

- **376 unit tests** — all pass
- **169 e2e tests** — 169 pass, 4 skip (ARM lower_bound_guard + 3 CVE xfails)
- **8 CVE cases** — 5 PASS, 3 skipped
- **CI** — all green (lint, unit 3.10/3.12/3.13, e2e)
- **v0.3.0 released** on GitHub
