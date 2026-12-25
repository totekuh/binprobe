"""Unit tests for struct_fields.struct_field_capacity."""

from binprobe.pcode.analysis.struct_fields import struct_field_capacity

from .._pcode_builders import calls as _calls
from .._pcode_builders import const, mkfunc, op, vn

PARAM1 = {
    "vn": "vbase",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}


def _stack_vn():
    return {
        "vn": "vbase",
        "highvar": "buf",
        "storage": {"description": "Stack[-0x80]:8", "kind": "stack"},
    }


class TestStructFieldCapacity:
    def test_basic_gap(self):
        """PTRADD(param, 19, 8) as dest, PTRADD(param, 21, 8) elsewhere → gap 16."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vdest", ins=[vn("vbase"), const(19), const(8)]),
                op(1, "PTRADD", out="vother", ins=[vn("vbase"), const(21), const(8)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 16
        assert "152..168" in detail

    def test_no_next_offset(self):
        """Only one PTRADD on the base — no gap computable."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vdest", ins=[vn("vbase"), const(19), const(8)]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        assert struct_field_capacity(f, "vdest") == (None, None)

    def test_multiple_offsets_picks_next(self):
        """Three PTRADDs: offsets 100, 152, 200. Gap for 152 → 200 = 48, not 100."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vlow", ins=[vn("vbase"), const(50), const(2)]),
                op(1, "PTRADD", out="vdest", ins=[vn("vbase"), const(19), const(8)]),
                op(2, "PTRADD", out="vhigh", ins=[vn("vbase"), const(25), const(8)]),
                op(3, "CALL", addr="1000"),
            ],
            calls=_calls([(3, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 48
        assert "152..200" in detail

    def test_stack_base_still_works(self):
        """PTRADD on a stack local — gap is valid (struct on stack)."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vdest", ins=[vn("vbase"), const(19), const(8)]),
                op(1, "PTRADD", out="vother", ins=[vn("vbase"), const(21), const(8)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[_stack_vn()],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 16
        assert "152..168" in detail

    def test_variable_index_skipped(self):
        """PTRADD with a varnode index (not const) is ignored in offset scan."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vdest", ins=[vn("vbase"), const(19), const(8)]),
                op(1, "PTRADD", out="vother", ins=[vn("vbase"), vn("vidx"), const(8)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        # Only one computable offset — no gap.
        assert struct_field_capacity(f, "vdest") == (None, None)

    def test_none_dest_vn(self):
        assert struct_field_capacity(mkfunc(), None) == (None, None)

    def test_dest_not_ptradd_returns_none(self):
        """Dest defined by COPY, not PTRADD."""
        f = mkfunc(
            ops=[
                op(0, "COPY", out="vdest", ins=[vn("vbase")]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        assert struct_field_capacity(f, "vdest") == (None, None)

    def test_different_elem_sizes(self):
        """PTRADD with elem_size=1 (char array) vs elem_size=8."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vdest", ins=[vn("vbase"), const(100), const(1)]),
                op(1, "PTRADD", out="vother", ins=[vn("vbase"), const(15), const(8)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        # dest at byte 100, next at byte 120 → gap 20
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 20
        assert "100..120" in detail

    def test_ptrsub_basic_gap(self):
        """PTRSUB(param, 76) as dest, PTRSUB(param, 92) elsewhere → gap 16."""
        f = mkfunc(
            ops=[
                op(0, "PTRSUB", out="vdest", ins=[vn("vbase"), const(76)]),
                op(1, "PTRSUB", out="vother", ins=[vn("vbase"), const(92)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 16
        assert "76..92" in detail

    def test_named_param(self):
        """Named param ('state') should be recognized as a param."""
        named = {
            "vn": "vbase",
            "highvar": "state",
            "storage": {"description": "r0:4", "kind": "register", "register": "r0"},
        }
        f = mkfunc(
            ops=[
                op(0, "PTRSUB", out="vdest", ins=[vn("vbase"), const(76)]),
                op(1, "PTRSUB", out="vother", ins=[vn("vbase"), const(92)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[named],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 16

    def test_mixed_ptradd_ptrsub(self):
        """PTRADD dest with a PTRSUB at a higher offset on same base."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vdest", ins=[vn("vbase"), const(19), const(8)]),
                op(1, "PTRSUB", out="vother", ins=[vn("vbase"), const(168)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 16
        assert "152..168" in detail

    def test_int_add_basic_gap(self):
        """INT_ADD(param, 884) as dest, INT_ADD(param, 920) elsewhere → gap 36."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vdest", ins=[vn("vbase"), const(884)]),
                op(1, "INT_ADD", out="vother", ins=[vn("vbase"), const(920)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 36
        assert "884..920" in detail

    def test_call_return_base(self):
        """Dest from CALL return + INT_ADD offset (CVE-2015-1863 pattern)."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vret", addr="a000"),
                op(1, "CAST", out="vcast", ins=[vn("vret")]),
                op(2, "INT_ADD", out="vdest", ins=[vn("vcast"), const(100)]),
                op(3, "INT_ADD", out="vother", ins=[vn("vcast"), const(132)]),
                op(4, "CALL", addr="b000"),
            ],
            calls=_calls([(4, "memcpy", [vn("vdest"), vn("vsrc"), vn("vlen")])]),
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 32
        assert "100..132" in detail

    def test_phi_node_base(self):
        """Dest through MULTIEQUAL (phi) + INT_ADD — same base from two paths."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vret1", addr="a000"),
                op(1, "CALL", out="vret2", addr="a000"),
                op(2, "MULTIEQUAL", out="vphi", ins=[vn("vret1"), vn("vret2")]),
                op(3, "INT_ADD", out="vdest", ins=[vn("vphi"), const(200)]),
                op(4, "INT_ADD", out="vother", ins=[vn("vphi"), const(264)]),
                op(5, "CALL", addr="b000"),
            ],
            calls=_calls([(5, "memcpy", [vn("vdest"), vn("vsrc"), vn("vlen")])]),
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 64
        assert "200..264" in detail

    def test_nested_struct_gap(self):
        """Two accesses through same LOAD (nested struct) share base, gap computed."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vaddr", ins=[vn("vbase"), const(0x10)]),
                op(1, "LOAD", out="vinner", ins=[const(0), vn("vaddr")], addr="A000"),
                op(2, "INT_ADD", out="vdest", ins=[vn("vinner"), const(0x20)]),
                op(3, "INT_ADD", out="vother", ins=[vn("vinner"), const(0x40)]),
                op(4, "CALL", addr="1000"),
            ],
            calls=_calls([(4, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 32
        assert "32..64" in detail

    def test_nested_struct_different_loads_same_key(self):
        """Two LOADs of same field at different addrs share structural key."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="va1", ins=[vn("vbase"), const(0x10)]),
                op(1, "LOAD", out="vi1", ins=[const(0), vn("va1")], addr="A000"),
                op(2, "INT_ADD", out="vdest", ins=[vn("vi1"), const(0x20)]),
                op(3, "INT_ADD", out="va2", ins=[vn("vbase"), const(0x10)]),
                op(4, "LOAD", out="vi2", ins=[const(0), vn("va2")], addr="B000"),
                op(5, "INT_ADD", out="vother", ins=[vn("vi2"), const(0x40)]),
                op(6, "CALL", addr="1000"),
            ],
            calls=_calls([(6, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        cap, detail = struct_field_capacity(f, "vdest")
        assert cap == 32
        assert "32..64" in detail

    def test_zero_offset_rejected(self):
        """INT_ADD(base, 0) gives offset 0 — struct base, not a field."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vdest", ins=[vn("vbase"), const(0)]),
                op(1, "INT_ADD", out="vother", ins=[vn("vbase"), const(32)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        assert struct_field_capacity(f, "vdest") == (None, None)

    def test_exclude_offsets_skips_intra_group(self):
        """exclude_offsets prevents intra-group byte offsets from shrinking gap.

        INT_ADD offsets 10, 11, 12, 20 on same base.  Without exclude:
        gap at 10 = 1 (to 11).  With exclude={11, 12}: gap at 10 = 10 (to 20).
        """
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vdest", ins=[vn("vbase"), const(10)]),
                op(1, "INT_ADD", out="v11", ins=[vn("vbase"), const(11)]),
                op(2, "INT_ADD", out="v12", ins=[vn("vbase"), const(12)]),
                op(3, "INT_ADD", out="v20", ins=[vn("vbase"), const(20)]),
                op(4, "CALL", addr="1000"),
            ],
            calls=_calls([(4, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[PARAM1],
        )
        cap_no_excl, _ = struct_field_capacity(f, "vdest")
        assert cap_no_excl == 1

        cap_excl, detail = struct_field_capacity(f, "vdest", exclude_offsets={11, 12})
        assert cap_excl == 10
        assert "10..20" in detail
