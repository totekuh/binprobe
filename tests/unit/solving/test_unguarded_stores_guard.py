"""Tests for cross-param guard detection in unguarded_stores."""

from binprobe.pcode.analysis.struct_map import StructMap
from binprobe.pcode.solving.unguarded_stores import check_unguarded_stores

from .._pcode_builders import blk, const, mkfunc, op, vn

PARAM_BUF = {
    "vn": "vbuf",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}
PARAM_LEN = {
    "vn": "vlen_param",
    "highvar": "param_2",
    "storage": {"description": "RSI:8", "kind": "register", "register": "RSI"},
}
PARAM_SRC = {
    "vn": "vsrc",
    "highvar": "param_3",
    "storage": {"description": "RDX:8", "kind": "register", "register": "RDX"},
}

STRUCT_MAP_DATA = {
    "test_struct": {
        "size": 256,
        "fields": [
            {"offset": 0, "name": "a", "size": 4, "type": "u32"},
            {"offset": 4, "name": "b", "size": 50, "type": "u8[50]"},
            {"offset": 54, "name": "c", "size": 8, "type": "ptr"},
        ],
    }
}


def _smap():
    return StructMap(STRUCT_MAP_DATA)


class TestParamGuardTagged:
    """Positive: sibling param guard exists, finding tagged param_guarded."""

    def test_basic_two_params(self):
        """(buf, buf_len) with CBRANCH on buf_len < 64 → param_guarded."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen_param"), const(64)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2], start="a0"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="a1"),
                blk(2, [0], [], [], start="a8"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        assert len(results) >= 1
        tagged = [c for c in results if c.get("param_guarded")]
        assert len(tagged) >= 1
        assert tagged[0]["capacity_confidence"] == "low"

    def test_three_params_guard_reaches_writes(self):
        """(buf, len, src) with CBRANCH on len — len flows to write dests."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen_param"), const(64)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2], start="a0"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="a1"),
                blk(2, [0], [], [], start="a8"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN, PARAM_SRC],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        tagged = [c for c in results if c.get("param_guarded")]
        assert len(tagged) >= 1


class TestParamGuardNotTagged:
    """Negative: no cross-param guard, finding fires normally."""

    def test_no_cbranch(self):
        """No CBRANCH at all → no param_guarded key."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
            ],
            blocks=[blk(0, [], [], [0, 1, 2, 3, 4, 5, 6], start="a0")],
            varnodes=[PARAM_BUF, PARAM_LEN, PARAM_SRC],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        for c in results:
            assert "param_guarded" not in c

    def test_guard_on_buf_param_not_sibling(self):
        """CBRANCH guards buf itself (not a sibling) → not tagged."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vbuf"), const(64)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2], start="a0"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="a1"),
                blk(2, [0], [], [], start="a8"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        for c in results:
            assert "param_guarded" not in c

    def test_non_dominating_branch(self):
        """CBRANCH after writes, doesn't dominate them → not tagged."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
                op(7, "INT_LESS", out="vcmp", ins=[vn("vlen_param"), const(64)]),
                op(8, "CBRANCH", ins=[const(10), vn("vcmp")]),
            ],
            blocks=[
                blk(0, [], [1], [0, 1, 2, 3, 4, 5, 6], start="a0"),
                blk(1, [0], [2, 3], [7, 8], start="a7"),
                blk(2, [1], [], [], start="a8"),
                blk(3, [1], [], [], start="a9"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        for c in results:
            assert "param_guarded" not in c
