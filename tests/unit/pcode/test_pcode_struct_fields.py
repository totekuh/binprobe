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

    def test_non_param_base_returns_none(self):
        """PTRADD on a stack local — not a struct pointer param."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vdest", ins=[vn("vbase"), const(19), const(8)]),
                op(1, "PTRADD", out="vother", ins=[vn("vbase"), const(21), const(8)]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[_stack_vn()],
        )
        assert struct_field_capacity(f, "vdest") == (None, None)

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
