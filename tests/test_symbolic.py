"""Tests for angr symbolic verification."""

from pathlib import Path

import pytest

try:
    from sem_boundcheck.symbolic import (
        load_project,
        verify_candidate_symbolic,
        verify_all_symbolic,
        _find_angr_func_addr,
        _translate_addr,
        _find_block_containing,
        _categorize_hook,
    )
    HAS_ANGR = True
except ImportError:
    HAS_ANGR = False


BINARY = Path(__file__).parent.parent / "data" / "mt_wifi.ko"
CACHE_DIR = Path.home() / ".cache" / "sem-boundcheck"
DECOMP_HASH = "e36d1d455074729e96eaf159ad897a878a817532889f4e163ae0490a0384433e"
DECOMP_DIR = CACHE_DIR / DECOMP_HASH


def has_binary():
    return BINARY.exists()


def has_cache():
    return (DECOMP_DIR / "functions").is_dir()


skip_no_angr = pytest.mark.skipif(not HAS_ANGR, reason="angr not installed")
skip_no_binary = pytest.mark.skipif(not has_binary(), reason="mt_wifi.ko not available")
skip_no_cache = pytest.mark.skipif(not has_cache(), reason="decompilation cache not available")


CVE_CANDIDATE = {
    "function": "RTMPDeFragmentDataFrame",
    "alloc_size": 0x800,
    "alloc_hex": "0x800",
    "guard_const": 0x92a,
    "guard_hex": "0x92a",
    "gap": 298,
    "alloc_line": 142,
    "guard_line": 100,
    "alloc_call": "allocation: RTMP_AllocateFragPacketBuffer(0x800)",
    "guard_check": "bound_check: __n + field <= __n_00 + 0x92a",
    "file": str(DECOMP_DIR / "functions/00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"),
    "func_addr_hex": "00087514",
}


@skip_no_angr
class TestCategorizeHook:
    def test_alloc_names(self):
        assert _categorize_hook("kmalloc") == "alloc"
        assert _categorize_hook("__kmalloc") == "alloc"
        assert _categorize_hook("vmalloc") == "alloc"
        assert _categorize_hook("dev_alloc_skb") == "alloc"

    def test_alloc_pattern(self):
        assert _categorize_hook("RTMP_AllocateFragPacketBuffer") == "alloc"
        assert _categorize_hook("os_alloc_mem") == "alloc"

    def test_memcopy_names(self):
        assert _categorize_hook("memmove") == "memcopy"
        assert _categorize_hook("memcpy") == "memcopy"
        assert _categorize_hook("memset") == "memcopy"

    def test_memcmp(self):
        assert _categorize_hook("memcmp") == "memcmp"

    def test_nop_names(self):
        assert _categorize_hook("printk") == "nop"
        assert _categorize_hook("kfree") == "nop"
        assert _categorize_hook("schedule") == "nop"

    def test_unknown_is_nop(self):
        assert _categorize_hook("some_random_func") == "nop"


@skip_no_angr
class TestTranslateAddr:
    def test_basic(self):
        assert _translate_addr(0x87600, 0x87514, 0x4774f0) == 0x4775dc

    def test_identity(self):
        assert _translate_addr(0x87514, 0x87514, 0x4774f0) == 0x4774f0

    def test_guard(self):
        assert _translate_addr(0x8774c, 0x87514, 0x4774f0) == 0x477728


@skip_no_angr
@skip_no_binary
class TestLoadProject:
    def test_loads(self):
        proj = load_project(BINARY)
        assert proj.arch.name == "MIPS32"

    def test_find_function(self):
        proj = load_project(BINARY)
        addr = _find_angr_func_addr(proj, "RTMPDeFragmentDataFrame")
        assert addr is not None
        assert addr > 0

    def test_missing_function(self):
        proj = load_project(BINARY)
        addr = _find_angr_func_addr(proj, "nonexistent_function_xyz")
        assert addr is None


@skip_no_angr
@skip_no_binary
class TestFindBlockContaining:
    def test_guard_block(self):
        proj = load_project(BINARY)
        func_addr = _find_angr_func_addr(proj, "RTMPDeFragmentDataFrame")
        guard_angr = func_addr + (0x8774c - 0x87514)
        func_end = func_addr + (0x878ff - 0x87514)
        block_start = _find_block_containing(proj, guard_angr, func_addr, func_end)
        assert block_start is not None
        assert block_start <= guard_angr


@skip_no_angr
@skip_no_binary
@skip_no_cache
class TestVerifyCandidate:
    def test_cve_target_sat(self):
        proj = load_project(BINARY)
        result = verify_candidate_symbolic(proj, CVE_CANDIDATE, DECOMP_DIR, timeout=30)
        assert result["status"] == "sat"
        assert result["gap"] == 298
        assert result["overflow_bytes"] > 0
        assert result["states_explored"] >= 1
        assert result["time_seconds"] < 30

    def test_missing_function(self):
        proj = load_project(BINARY)
        candidate = {**CVE_CANDIDATE, "function": "nonexistent_xyz"}
        result = verify_candidate_symbolic(proj, candidate, DECOMP_DIR, timeout=5)
        assert result["status"] == "error"


@skip_no_angr
@skip_no_binary
@skip_no_cache
class TestVerifyAll:
    def test_single_candidate(self):
        result = verify_all_symbolic([CVE_CANDIDATE], BINARY, DECOMP_DIR, timeout=30)
        assert result["summary"]["total_candidates"] == 1
        assert result["summary"]["confirmed_symbolic"] == 1
        assert len(result["confirmed"]) == 1
        assert result["confirmed"][0]["symbolic"]["status"] == "sat"
