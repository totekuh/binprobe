"""Unit tests for unguarded_stores spanning-capacity / field-gap regressions."""

from binprobe.pcode.solving.unguarded_stores import check_unguarded_stores

from .._pcode_builders import PARAM_BUF, PARAM_SRC, const, make_smap, mkfunc, op, vn

_smap = make_smap

# A destination param carrying a trusted struct-pointer type annotation, so
# varnode_base_type resolves "test_struct" directly (medium confidence) rather
# than inferring it from the observed offset set (low confidence).
PARAM_BUF_STRUCT = {
    "vn": "vbuf",
    "highvar": "param_1",
    "type": "test_struct *",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}


# ---------------------------------------------------------------------------
# Spanning-capacity gate: multi-field writes within a large struct are not an
# overflow of field #1; only writes past the struct region fire.
# ---------------------------------------------------------------------------
class TestSpanningCapacity:
    def test_multifield_write_within_large_struct_no_finding(self):
        """Regression (a): inlined copy across several fields of a large struct.

        STOREs at offsets {0,4,100,200} (a runtime-derived store at offset 0
        keeps the length gate satisfied) on a 256-byte test_struct.  Extent =
        208 <= struct size 256, so the writes stay inside the struct region.
        Measuring against the struct REGION (not field #1's 50-byte capacity)
        means NO finding — this is the historical field-gap false positive.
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
            ],
            varnodes=[PARAM_BUF_STRUCT, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_within_struct_no_high_confidence(self):
        """Regression (a), stated as the no-high-confidence invariant.

        Even via inference (untyped param), a multi-field write that stays
        inside the inferred struct produces no finding at all — so certainly
        no high/medium-confidence finding.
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
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert [c for c in cands if c["capacity_confidence"] in ("high", "medium")] == []
        assert cands == []

    def test_overflow_past_struct_end_fires(self):
        """Regression (b): a write past the struct end is still a finding.

        Same field layout but with an extra store at offset 300 (> struct size
        256).  Extent 308 > 256 exceeds the spanning capacity -> finding, at
        medium confidence (trusted struct-pointer type).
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
                op(7, "INT_ADD", out="vd4", ins=[vn("vbuf"), const(300)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 8)], addr="a4"),
            ],
            varnodes=[PARAM_BUF_STRUCT, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 1
        assert cands[0]["alloc_size"] == 256
        assert cands[0]["capacity_confidence"] == "medium"


class TestPointerLoadNotLength:
    def test_pointer_base_load_not_counted_as_length(self):
        """Regression (fix 2): a LOADed base pointer is not a copy length.

        ``obj->buf`` is produced by a LOAD but used as the destination *base*
        with constant offsets — a fixed inlined write, not a variable copy.
        It must not be misclassified as a runtime length (which would let the
        group fire).  No genuine length_vns -> no finding.
        """
        vbufp = {"vn": "vbufp", "type": "char *", "storage": {"kind": "register"}}
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vfield", ins=[vn("vobj"), const(0x10)], addr="a0"),
                op(1, "LOAD", out="vbufp", ins=[const(433, 8), vn("vfield")], addr="a1"),
                op(2, "INT_ADD", out="vd1", ins=[vn("vbufp"), const(0)], addr="a2"),
                op(3, "STORE", ins=[const(433, 8), vn("vd1"), const(0, 8)], addr="a3"),
                op(4, "INT_ADD", out="vd2", ins=[vn("vbufp"), const(8)], addr="a4"),
                op(5, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a5"),
                op(6, "INT_ADD", out="vd3", ins=[vn("vbufp"), const(16)], addr="a6"),
                op(7, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a7"),
            ],
            varnodes=[
                {"vn": "vobj", "highvar": "param_1", "storage": {"kind": "register"}},
                vbufp,
            ],
        )
        cands = check_unguarded_stores(f, struct_map=None)
        assert cands == []
