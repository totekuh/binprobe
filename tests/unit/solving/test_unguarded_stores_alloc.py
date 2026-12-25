"""Unit tests for alloc-bounded suppression in unguarded_stores."""

from binprobe.pcode.solving.unguarded_stores import check_unguarded_stores

from .._pcode_builders import PARAM_BUF, PARAM_SRC, calls, const, make_smap, mkfunc, op, vn

_smap = make_smap


class TestAllocCoveredSuppressed:
    """Allocation size is ground truth: when it covers every write, no finding.

    An allocation whose const size (or runtime size matching the copy length)
    is at least the write extent proves the writes are in bounds — the group
    is suppressed entirely rather than fired at reduced confidence.
    """

    def test_malloc_const_covers_extent(self):
        """malloc(256) -> stores reach offset 208 < 256 -> no finding."""
        f = mkfunc(
            ops=[
                # malloc(256) returns vret
                op(0, "CALL", out="vret", ins=[const(0xDEAD, 8)], addr="a0"),
                # LOAD-derived length (triggers the checker)
                op(1, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a1"),
                # Stores through vret at various offsets
                op(2, "INT_ADD", out="vd1", ins=[vn("vret"), const(4)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(4, "INT_ADD", out="vd2", ins=[vn("vret"), vn("vlen")]),
                op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(6, "INT_ADD", out="vd3", ins=[vn("vret"), const(100)]),
                op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
                op(8, "INT_ADD", out="vd4", ins=[vn("vret"), const(200)]),
                op(9, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 8)], addr="a5"),
            ],
            calls=calls([(0, "malloc", [const(256, 8)])]),
            varnodes=[
                PARAM_SRC,
                {"vn": "vret", "highvar": "local_ret", "storage": {"kind": "register"}},
            ],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert cands == []

    def test_kmalloc_const_covers_extent(self):
        """kmalloc(512) -> stores reach offset 104 < 512 -> no finding."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vret", ins=[const(0xDEAD, 8)], addr="a0"),
                op(1, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a1"),
                op(2, "INT_ADD", out="vd1", ins=[vn("vret"), const(4)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(4, "INT_ADD", out="vd2", ins=[vn("vret"), vn("vlen")]),
                op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(6, "INT_ADD", out="vd3", ins=[vn("vret"), const(100)]),
                op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
            ],
            calls=calls([(0, "kmalloc", [const(512, 8), const(0x20, 4)])]),
            varnodes=[
                PARAM_SRC,
                {"vn": "vret", "highvar": "local_ret", "storage": {"kind": "register"}},
            ],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert cands == []

    def test_unknown_alloc_wrapper_const(self):
        """amalloc_private(256) wrapper covers extent 104 -> no finding."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vret", ins=[const(0xDEAD, 8)], addr="a0"),
                op(1, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a1"),
                op(2, "INT_ADD", out="vd1", ins=[vn("vret"), const(4)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(4, "INT_ADD", out="vd2", ins=[vn("vret"), vn("vlen")]),
                op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(6, "INT_ADD", out="vd3", ins=[vn("vret"), const(100)]),
                op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
            ],
            calls=calls([(0, "amalloc_private", [const(256, 8)])]),
            varnodes=[
                PARAM_SRC,
                {"vn": "vret", "highvar": "local_ret", "storage": {"kind": "register"}},
            ],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert cands == []

    def test_variable_size_alloc_matching_length(self):
        """malloc(vlen) sized by the same copy length -> safe -> no finding."""
        f = mkfunc(
            ops=[
                # LOAD-derived length
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                # malloc(vlen)
                op(1, "CALL", out="vret", ins=[const(0xDEAD, 8)], addr="a1"),
                # Stores through vret
                op(2, "INT_ADD", out="vd1", ins=[vn("vret"), const(4)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(4, "INT_ADD", out="vd2", ins=[vn("vret"), vn("vlen")]),
                op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(6, "INT_ADD", out="vd3", ins=[vn("vret"), const(100)]),
                op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
            ],
            calls=calls([(1, "malloc", [vn("vlen", 8)])]),
            varnodes=[
                PARAM_SRC,
                {"vn": "vret", "highvar": "local_ret", "storage": {"kind": "register"}},
            ],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert cands == []


class TestAllocBoundedNotTagged:
    """Cases where alloc_bounded should NOT be set."""

    def test_param_dest_no_alloc(self):
        """STORE through function parameter (no allocation), overflow past end.

        No allocation to bound the base, so capacity comes from the inferred
        struct size; writes reach offset 300 > size 256 -> fires (low, inferred
        type) and is never tagged alloc_bounded.
        """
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
                op(9, "INT_ADD", out="vd5", ins=[vn("vbuf"), const(300)]),
                op(10, "STORE", ins=[const(433, 8), vn("vd5"), const(0, 8)], addr="a5"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 1
        assert "alloc_bounded" not in cands[0]
        assert cands[0]["capacity_confidence"] == "low"

    def test_alloc_too_small(self):
        """malloc(32) but writes reach offset 208 -> real overflow, not tagged."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vret", ins=[const(0xDEAD, 8)], addr="a0"),
                op(1, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a1"),
                op(2, "INT_ADD", out="vd1", ins=[vn("vret"), const(4)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(4, "INT_ADD", out="vd2", ins=[vn("vret"), vn("vlen")]),
                op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(6, "INT_ADD", out="vd3", ins=[vn("vret"), const(100)]),
                op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
                op(8, "INT_ADD", out="vd4", ins=[vn("vret"), const(200)]),
                op(9, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 8)], addr="a5"),
            ],
            calls=calls([(0, "malloc", [const(32, 8)])]),
            varnodes=[
                PARAM_SRC,
                {"vn": "vret", "highvar": "local_ret", "storage": {"kind": "register"}},
            ],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 1
        assert "alloc_bounded" not in cands[0]

    def test_alloc_const_smaller_than_extent(self):
        """kmalloc(64) but stores reach offset 104 -> not tagged."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vret", ins=[const(0xDEAD, 8)], addr="a0"),
                op(1, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a1"),
                op(2, "INT_ADD", out="vd1", ins=[vn("vret"), const(4)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(4, "INT_ADD", out="vd2", ins=[vn("vret"), vn("vlen")]),
                op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(6, "INT_ADD", out="vd3", ins=[vn("vret"), const(100)]),
                op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
            ],
            calls=calls([(0, "kmalloc", [const(64, 8), const(0x20, 4)])]),
            varnodes=[
                PARAM_SRC,
                {"vn": "vret", "highvar": "local_ret", "storage": {"kind": "register"}},
            ],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 1
        assert "alloc_bounded" not in cands[0]

    def test_variable_alloc_unrelated_length(self):
        """malloc(vother) where vother != vlen -> not tagged."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "LOAD", out="vother", ins=[const(433, 8), vn("vsrc")], addr="a0b"),
                op(2, "CALL", out="vret", ins=[const(0xDEAD, 8)], addr="a1"),
                op(3, "INT_ADD", out="vd1", ins=[vn("vret"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vret"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vret"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
            ],
            calls=calls([(2, "malloc", [vn("vother", 8)])]),
            varnodes=[
                PARAM_SRC,
                {"vn": "vret", "highvar": "local_ret", "storage": {"kind": "register"}},
            ],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 1
        assert "alloc_bounded" not in cands[0]
