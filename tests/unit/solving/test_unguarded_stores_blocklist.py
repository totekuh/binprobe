"""Integration tests: GnuBuildId blocklist through unguarded_stores checker.

Verifies that the struct_map blocklist and minimum catalog size prevent
false positives in the full checker pipeline — not just infer_type()
isolation. Each test builds a function with STORE patterns at GnuBuildId
offsets {0, 4, 8, 12, 16}, passes a struct_map through
check_unguarded_stores, and asserts no false findings from blocklisted
struct capacity.
"""

from binprobe.pcode.analysis.struct_map import StructMap
from binprobe.pcode.solving.unguarded_stores import check_unguarded_stores

from .._pcode_builders import PARAM_BUF, PARAM_SRC, const, mkfunc, op, vn

GNU_BUILD_ID_ONLY = StructMap(
    {
        "GnuBuildId": {
            "size": 36,
            "fields": [
                {"offset": 0, "name": "namesz", "size": 4, "type": "u32"},
                {"offset": 4, "name": "descsz", "size": 4, "type": "u32"},
                {"offset": 8, "name": "type", "size": 4, "type": "u32"},
                {"offset": 12, "name": "name", "size": 4, "type": "char[4]"},
                {"offset": 16, "name": "desc", "size": 20, "type": "u8[20]"},
            ],
        },
    }
)

GNU_BUILD_ID_PLUS_ELF = StructMap(
    {
        "GnuBuildId": {
            "size": 36,
            "fields": [
                {"offset": 0, "name": "namesz", "size": 4, "type": "u32"},
                {"offset": 4, "name": "descsz", "size": 4, "type": "u32"},
                {"offset": 8, "name": "type", "size": 4, "type": "u32"},
                {"offset": 12, "name": "name", "size": 4, "type": "char[4]"},
                {"offset": 16, "name": "desc", "size": 20, "type": "u8[20]"},
            ],
        },
        "Elf32_Shdr": {
            "size": 40,
            "fields": [
                {"offset": 0, "name": "sh_name", "size": 4, "type": "u32"},
                {"offset": 4, "name": "sh_type", "size": 4, "type": "u32"},
                {"offset": 8, "name": "sh_flags", "size": 4, "type": "u32"},
            ],
        },
    }
)

REAL_CATALOG = StructMap(
    {
        "GnuBuildId": {
            "size": 36,
            "fields": [
                {"offset": 0, "name": "namesz", "size": 4, "type": "u32"},
                {"offset": 4, "name": "descsz", "size": 4, "type": "u32"},
                {"offset": 8, "name": "type", "size": 4, "type": "u32"},
                {"offset": 12, "name": "name", "size": 4, "type": "char[4]"},
                {"offset": 16, "name": "desc", "size": 20, "type": "u8[20]"},
            ],
        },
        "real_a": {
            "size": 512,
            "fields": [
                {"offset": 0, "name": "hdr", "size": 8, "type": "ptr"},
                {"offset": 64, "name": "data", "size": 128, "type": "buf"},
            ],
        },
        "real_b": {
            "size": 1024,
            "fields": [
                {"offset": 0, "name": "version", "size": 4, "type": "u32"},
                {"offset": 256, "name": "payload", "size": 256, "type": "buf"},
            ],
        },
        "real_c": {
            "size": 128,
            "fields": [
                {"offset": 0, "name": "id", "size": 4, "type": "u32"},
                {"offset": 4, "name": "buf", "size": 50, "type": "u8[50]"},
                {"offset": 54, "name": "next", "size": 8, "type": "ptr"},
                {"offset": 100, "name": "flags", "size": 4, "type": "u32"},
            ],
        },
    }
)


def _gnubuildid_offset_func():
    """Function with STOREs at GnuBuildId offsets {0, 4, 8, 12} + LOAD length.

    Without the blocklist, infer_type would match GnuBuildId (4-byte fields)
    and report a massive gap overflow — a classic FP on stripped binaries.

    One STORE dest uses vlen (LOAD output) so the checker sees a runtime-derived
    destination and doesn't bail at the length_vns gate.
    """
    return mkfunc(
        ops=[
            op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
            op(1, "STORE", ins=[const(433, 8), vn("vbuf"), vn("vlen", 8)], addr="a1"),
            op(2, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
            op(3, "STORE", ins=[const(433, 8), vn("vd1"), const(0, 4)], addr="a2"),
            op(4, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(8)]),
            op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 4)], addr="a3"),
            op(6, "INT_ADD", out="vd3", ins=[vn("vbuf"), vn("vlen")]),
            op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
        ],
        varnodes=[PARAM_BUF, PARAM_SRC],
    )


def _wide_offset_func():
    """Function with STOREs at offsets 0, 4, 8, 16 — 4 out of 5 GnuBuildId fields."""
    return mkfunc(
        ops=[
            op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
            op(1, "STORE", ins=[const(433, 8), vn("vbuf"), vn("vlen", 8)], addr="a1"),
            op(2, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
            op(3, "STORE", ins=[const(433, 8), vn("vd1"), const(0, 8)], addr="a2"),
            op(4, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
            op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 4)], addr="a3"),
            op(6, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(16)]),
            op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 20)], addr="a4"),
        ],
        varnodes=[PARAM_BUF, PARAM_SRC],
    )


def _cap_detail(c):
    """Extract capacity description from candidate (may be in alloc_call or capacity_detail)."""
    return (c.get("alloc_call") or "") + " " + (c.get("capacity_detail") or "")


class TestGnuBuildIdOnlyNoFindings:
    """GnuBuildId-only struct_map must not produce findings via checker."""

    def test_no_finding_gnubuildid_only(self):
        f = _gnubuildid_offset_func()
        cands = check_unguarded_stores(f, struct_map=GNU_BUILD_ID_ONLY)
        gnubuildid_cands = [c for c in cands if "GnuBuildId" in _cap_detail(c)]
        assert gnubuildid_cands == [], "GnuBuildId capacity must never appear"

    def test_no_finding_wide_offsets(self):
        f = _wide_offset_func()
        cands = check_unguarded_stores(f, struct_map=GNU_BUILD_ID_ONLY)
        gnubuildid_cands = [c for c in cands if "GnuBuildId" in _cap_detail(c)]
        assert gnubuildid_cands == [], "GnuBuildId must not be used for capacity"


class TestAllElfMetadataNoFindings:
    """Catalog with only ELF metadata structs — still no blocklisted findings."""

    def test_gnubuildid_plus_elf_shdr(self):
        f = _gnubuildid_offset_func()
        cands = check_unguarded_stores(f, struct_map=GNU_BUILD_ID_PLUS_ELF)
        for c in cands:
            detail = _cap_detail(c)
            assert "GnuBuildId" not in detail
            assert "Elf32_Shdr" not in detail


class TestRealCatalogBlocklistStillActive:
    """GnuBuildId in a real catalog — still never used for capacity."""

    def test_gnubuildid_skipped_despite_offset_match(self):
        f = _gnubuildid_offset_func()
        cands = check_unguarded_stores(f, struct_map=REAL_CATALOG)
        for c in cands:
            detail = _cap_detail(c)
            assert "GnuBuildId" not in detail, (
                f"GnuBuildId should never be used for capacity: {detail}"
            )

    def test_real_struct_capacity_recovered(self):
        """STOREs past real_c end with LOAD-derived dest → finding uses real_c.

        Constant-offset stores at {4, 54, 100} match real_c (inferred), a
        vlen-derived dest passes the length_vns gate, and a store at offset 130
        overflows past real_c's 128-byte size so the spanning capacity is
        exceeded → finding attributed to real_c.
        """
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "STORE", ins=[const(433, 8), vn("vbuf"), vn("vlen", 8)], addr="a1"),
                op(2, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd1"), const(0, 50)], addr="a2"),
                op(4, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(54)]),
                op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(6, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
                op(8, "INT_ADD", out="vd4", ins=[vn("vbuf"), vn("vlen")]),
                op(9, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 4)], addr="a5"),
                op(10, "INT_ADD", out="vd5", ins=[vn("vbuf"), const(130)]),
                op(11, "STORE", ins=[const(433, 8), vn("vd5"), const(0, 8)], addr="a6"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=REAL_CATALOG)
        assert len(cands) >= 1, "runtime-derived dest + real_c overflow → finding"
        assert "real_c" in _cap_detail(cands[0])


class TestNoneStructMapUnchanged:
    """No struct_map — checker uses field gap, unaffected by blocklist."""

    def test_field_gap_fallback_still_works(self):
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(100)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(200)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=None)
        assert len(cands) == 1
        assert cands[0]["alloc_size"] == 100
