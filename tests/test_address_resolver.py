"""Tests for binary address resolution from ghidra-decomp sidecar data."""

import json
from pathlib import Path

import pytest

from sem_boundcheck.address_resolver import (
    address_from_path,
    find_alloc_call_site,
    find_guard_address,
    load_sidecar,
    resolve_candidate,
    _extract_alloc_name,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FUNCTIONS_DIR = FIXTURES_DIR / "functions"

CACHE_DIR = Path.home() / ".cache" / "sem-boundcheck"
DECOMP_HASH = "e36d1d455074729e96eaf159ad897a878a817532889f4e163ae0490a0384433e"
DECOMP_DIR = CACHE_DIR / DECOMP_HASH


def has_cache():
    return (DECOMP_DIR / "functions").is_dir()


class TestAddressFromPath:
    def test_rtmp_defragment(self):
        path = "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"
        assert address_from_path(path) == 0x87514

    def test_sae_handle_auth(self):
        path = "000d84c8_3629c9d63ea93bd60bd05377_sae_handle_auth.c"
        assert address_from_path(path) == 0xd84c8

    def test_rtmp_ioctl(self):
        path = "00032988_4a47a7751e799d45fe4def06_RTMPIoctlSetWSCOOB.c"
        assert address_from_path(path) == 0x32988

    def test_rtmp_check_mcast(self):
        path = "0001c4cc_d7b40680bc8ddc5182b15335_RTMPCheckMcast.c"
        assert address_from_path(path) == 0x1c4cc

    def test_absolute_path(self):
        path = "/some/dir/functions/00087514_402ecb59_RTMPDeFragmentDataFrame.c"
        assert address_from_path(path) == 0x87514

    def test_leading_zeros(self):
        path = "000100d4_abc123_set_wdev_if_addr.c"
        assert address_from_path(path) == 0x100d4


class TestExtractAllocName:
    def test_rtmp_alloc(self):
        assert _extract_alloc_name("allocation: RTMP_AllocateFragPacketBuffer(0x800)") == "RTMP_AllocateFragPacketBuffer"

    def test_kmalloc(self):
        assert _extract_alloc_name("allocation: kmalloc(0x200)") == "kmalloc"

    def test_vmalloc(self):
        assert _extract_alloc_name("allocation: vmalloc(0x21)") == "vmalloc"

    def test_os_alloc_mem(self):
        assert _extract_alloc_name("allocation: os_alloc_mem(0x1f)") == "os_alloc_mem"

    def test_no_match(self):
        assert _extract_alloc_name("bound_check: x < 0x92a") is None


@pytest.mark.skipif(not has_cache(), reason="decompilation cache not available")
class TestLoadSidecar:
    def test_loads_rtmp_defragment(self):
        source = "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"
        sidecar = load_sidecar(DECOMP_DIR, source)
        assert sidecar is not None
        assert sidecar["name"] == "RTMPDeFragmentDataFrame"
        assert sidecar["address"] == "00087514"

    def test_has_calls(self):
        source = "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"
        sidecar = load_sidecar(DECOMP_DIR, source)
        assert len(sidecar["calls"]) > 0
        call_names = [c["name"] for c in sidecar["calls"]]
        assert "RTMP_AllocateFragPacketBuffer" in call_names

    def test_has_body_ranges(self):
        source = "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"
        sidecar = load_sidecar(DECOMP_DIR, source)
        assert len(sidecar["body_ranges"]) > 0
        assert sidecar["body_ranges"][0]["start"] == "00087514"

    def test_missing_file_returns_none(self):
        result = load_sidecar(DECOMP_DIR, "nonexistent_file.c")
        assert result is None


@pytest.mark.skipif(not has_cache(), reason="decompilation cache not available")
class TestFindAllocCallSite:
    def test_finds_rtmp_alloc(self):
        source = "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"
        sidecar = load_sidecar(DECOMP_DIR, source)
        addr = find_alloc_call_site(sidecar, "allocation: RTMP_AllocateFragPacketBuffer(0x800)")
        assert addr == 0x8784c

    def test_finds_memmove(self):
        source = "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"
        sidecar = load_sidecar(DECOMP_DIR, source)
        addr = find_alloc_call_site(sidecar, "allocation: memmove(0x100)")
        assert addr == 0x87600

    def test_no_match_returns_none(self):
        source = "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"
        sidecar = load_sidecar(DECOMP_DIR, source)
        addr = find_alloc_call_site(sidecar, "allocation: nonexistent_func(0x100)")
        assert addr is None


@pytest.mark.skipif(not has_cache(), reason="decompilation cache not available")
class TestFindGuardAddress:
    def test_finds_0x92a_in_assembly(self):
        asm_path = DECOMP_DIR / "assembly" / "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.s"
        if not asm_path.exists():
            pytest.skip("assembly file not available")
        addr = find_guard_address(asm_path, 0x92a, 0x87514, 0x878ff)
        assert addr is not None
        assert 0x87514 <= addr <= 0x878ff

    def test_nonexistent_const_returns_none(self):
        asm_path = DECOMP_DIR / "assembly" / "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.s"
        if not asm_path.exists():
            pytest.skip("assembly file not available")
        addr = find_guard_address(asm_path, 0xDEADBEEF, 0x87514, 0x878ff)
        assert addr is None

    def test_missing_file_returns_none(self):
        addr = find_guard_address(Path("/nonexistent.s"), 0x92a, 0, 0xFFFF)
        assert addr is None


@pytest.mark.skipif(not has_cache(), reason="decompilation cache not available")
class TestResolveCandidate:
    def test_resolves_cve_target(self):
        candidate = {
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
            "file": str(DECOMP_DIR / "functions" / "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c"),
        }
        resolved = resolve_candidate(candidate, DECOMP_DIR)
        assert resolved is not None
        assert resolved["func_addr"] == 0x87514
        assert resolved["alloc_call_site"] == 0x8784c
        assert resolved["body_start"] == 0x87514
        assert resolved["body_end"] == 0x878ff
        assert resolved["guard_addr"] is not None
