"""Unit tests for unguarded_stores.check_unguarded_stores."""

import json

from binprobe.pcode.solving.unguarded_stores import check_unguarded_stores

from .._pcode_builders import PARAM_BUF, PARAM_SRC, blk, const, make_smap, mkfunc, op, vn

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


def _write_caller_pcode(tmp_path, addr, callee_addr, arg_types=None):
    """Write minimal caller pcode JSON to tmp_path/functions/<addr>_caller.pcode.json."""
    funcs_dir = tmp_path / "functions"
    funcs_dir.mkdir(exist_ok=True)
    call_record = {
        "seq": 0,
        "op": "CALL",
        "callee": "callee_func",
        "callee_addr": callee_addr,
        "args": [{"vn": "ca0", "size": 8}],
    }
    if arg_types is not None:
        call_record["arg_types"] = arg_types
    data = {
        "schema_version": 9,
        "function": "caller_func",
        "entry": addr,
        "arch": "test",
        "ops": [{"seq": 0, "op": "CALL", "inputs": [], "addr": "5000"}],
        "varnodes": [],
        "blocks": [],
        "calls": [call_record],
        "locals": [],
        "rodata": [],
    }
    path = funcs_dir / f"{addr}_caller.pcode.json"
    path.write_text(json.dumps(data))
    return path


class TestCheckUnguardedStores:
    def test_basic_unguarded(self):
        """STOREs span past the struct end (offset 300 > size 256), no guard.

        Writes at offsets {0,4,100,200,300} on a test_struct (inferred from the
        matching offset set): the 300-byte store reaches past the 256-byte
        struct, so the spanning capacity (struct size) is exceeded -> finding.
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
        c = cands[0]
        assert c["function"] == "t"
        assert c["guard_type"] == "none"
        assert c["z3_status"] == "not_applicable"
        assert c["alloc_size"] == 256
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
                blk(1, [0], [], [], start="300"),
                blk(2, [0], [], [3, 4, 5, 6, 7, 8], start="200"),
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

    def test_field_gap_byte_stride_not_1byte_cap(self):
        """Contiguous byte stores don't create artificial 1-byte gaps.

        6 × 1B stores at offsets 100-105 + anchor at 200.  Without fix:
        gap 100→101 = 1.  With fix: intra-group offsets 101-105 excluded,
        gap 100→200 = 100.  Variable write can still overflow 100 bytes,
        so finding fires but with correct capacity.
        """
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd0", ins=[vn("vbuf"), vn("vlen")]),
                op(2, "STORE", ins=[const(433, 8), vn("vd0"), const(0, 1)], addr="a1"),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(100)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), const(0, 1)], addr="a2"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(101)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 1)], addr="a3"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(102)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 1)], addr="a4"),
                op(9, "INT_ADD", out="vd4", ins=[vn("vbuf"), const(103)]),
                op(10, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 1)], addr="a5"),
                op(11, "INT_ADD", out="vd5", ins=[vn("vbuf"), const(104)]),
                op(12, "STORE", ins=[const(433, 8), vn("vd5"), const(0, 1)], addr="a6"),
                op(13, "INT_ADD", out="vd6", ins=[vn("vbuf"), const(105)]),
                op(14, "STORE", ins=[const(433, 8), vn("vd6"), const(0, 1)], addr="a7"),
                op(15, "INT_ADD", out="vd7", ins=[vn("vbuf"), const(200)]),
                op(16, "STORE", ins=[const(433, 8), vn("vd7"), const(0, 4)], addr="a8"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=None)
        assert len(cands) == 1
        assert cands[0]["alloc_size"] == 100
        assert "100..200" in cands[0]["alloc_call"]


class TestFieldGapConfidenceDowngrade:
    def test_field_gap_gets_low_confidence(self):
        """Field-gap capacity → capacity_confidence='low'."""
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
        assert cands[0]["capacity_confidence"] == "low"
        assert "field gap" in cands[0]["alloc_call"]

    def test_field_gap_tier_is_suspected(self):
        """Field-gap + det=medium → suspected tier → confidence=low."""
        from binprobe.pcode.analysis.finding_tier import classify_tier

        cand = {
            "guard_type": "none",
            "capacity_confidence": "low",
            "alloc_size": 100,
        }
        assert classify_tier(cand) == "suspected"

    def test_struct_map_keeps_medium(self):
        """Trusted struct-pointer type + overflow past struct end -> medium.

        The destination param is typed ``test_struct *`` (trusted), so the
        spanning capacity is the struct size at medium confidence.  Writes
        reach offset 300 > size 256 -> finding fires against the whole struct.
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
        assert cands[0]["capacity_confidence"] == "medium"
        assert cands[0]["alloc_size"] == 256
        assert "field gap" not in cands[0]["alloc_call"]
        assert "test_struct" in cands[0]["alloc_call"]


# ---------------------------------------------------------------------------
# Integration: full check_unguarded_stores with caller arg_types
# ---------------------------------------------------------------------------

PARAM_BUF_U8 = {
    "vn": "vbuf",
    "highvar": "param_1",
    "type": "u8 *",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}


class TestCheckUnguardedStoresCallerType:
    def test_caller_type_bypasses_infer_type(self, tmp_path):
        """Varnode type is u8*, caller provides struct type → spanning capacity.

        Caller arg_types give ``test_struct *`` (trusted).  Writes reach offset
        300 > struct size 256, so the spanning capacity (struct size) is
        exceeded and the finding fires at medium confidence.
        """
        f = mkfunc(
            entry="00002000",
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
            varnodes=[PARAM_BUF_U8, PARAM_SRC],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["test_struct *"])
        ctx = {"callgraph": {"00002000": ["00003000"]}, "decomp_dir": str(tmp_path)}
        cands = check_unguarded_stores(f, struct_map=_smap(), caller_ctx=ctx)
        assert len(cands) == 1
        assert cands[0]["alloc_size"] == 256
        assert cands[0]["capacity_confidence"] == "medium"
        assert "test_struct" in cands[0]["alloc_call"]

    def test_no_caller_ctx_falls_back(self):
        """Without caller_ctx, struct type is inferred (low confidence).

        Overflow past the struct end (offset 300 > size 256) fires; because the
        type is only inferred from the offset set, capacity confidence is low.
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
        assert cands[0]["alloc_size"] == 256
        assert cands[0]["capacity_confidence"] == "low"
