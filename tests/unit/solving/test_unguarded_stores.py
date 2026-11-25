"""Unit tests for unguarded_stores.check_unguarded_stores."""

from binprobe.pcode.analysis.struct_map import StructMap
from binprobe.pcode.solving.unguarded_stores import check_unguarded_stores

from .._pcode_builders import blk, const, mkfunc, op, vn

PARAM_BUF = {
    "vn": "vbuf",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}
PARAM_SRC = {
    "vn": "vsrc",
    "highvar": "param_2",
    "storage": {"description": "RSI:8", "kind": "register", "register": "RSI"},
}

SAMPLE_STRUCTS = {
    "test_struct": {
        "size": 256,
        "fields": [
            {"offset": 0, "name": "header", "size": 4, "type": "u32"},
            {"offset": 4, "name": "buf", "size": 50, "type": "u8[50]"},
            {"offset": 54, "name": "next_field", "size": 8, "type": "ptr"},
            {"offset": 100, "name": "flags", "size": 4, "type": "u32"},
            {"offset": 200, "name": "tail", "size": 8, "type": "u64"},
        ],
    }
}


def _smap():
    return StructMap(SAMPLE_STRUCTS)


class TestCheckUnguardedStores:
    def test_basic_unguarded(self):
        """STOREs at param+offsets, LOAD-derived length, struct_map cap, no guard."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
                op(7, "INT_ADD", out="vd4", ins=[vn("vbuf"), const(200)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 8)], addr="a4"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 1
        c = cands[0]
        assert c["function"] == "t"
        assert c["guard_type"] == "none"
        assert c["z3_status"] == "not_applicable"
        assert c["alloc_size"] == 50
        assert c["sink"] == "inlined_memcpy"

    def test_guarded_no_finding(self):
        """CBRANCH constraining length with constant >= GUARD_MIN → no finding."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen"), const(64)]),
                op(2, "CBRANCH", ins=[const(0x200, 8), vn("vcmp")], addr="a1"),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2], start="100"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="200"),
                blk(2, [0], [], [], start="300"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_too_few_stores(self):
        """Only 2 STOREs — below threshold, not an inlined memcpy."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen")], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(100)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 4)], addr="a2"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_no_capacity_no_finding(self):
        """STOREs exist but struct_map has no matching type → no finding."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(9999)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen")], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(9998)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(9997)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_no_load_derived_length(self):
        """STOREs with only constant offsets, no LOAD-derived length → no finding."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(1, "STORE", ins=[const(433, 8), vn("vd1"), const(0, 8)], addr="a0"),
                op(2, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(100)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 4)], addr="a1"),
                op(4, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(200)]),
                op(5, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a2"),
            ],
            varnodes=[PARAM_BUF],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_no_struct_map_uses_field_gap(self):
        """Without struct_map, falls back to struct_field_capacity gap."""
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
        assert "100..200" in cands[0]["alloc_call"]
