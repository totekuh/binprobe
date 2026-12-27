"""Unit tests for multi-step bound constant folding in _bound_operand_const."""

from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.solving.bounds import bound_operand_const
from binprobe.pcode.solving.solver import check_guard_overflow


def _check(opc, ins, len_idx, sink_on_true, capacity, width=32, extra_ops=None, cond_vn=None):
    ops = list(extra_ops or [])
    cmp = op(len(ops), opc, out="vc", ins=ins)
    ops.append(cmp)
    f = mkfunc(ops=ops)
    len_idx_map = {(cmp["seq"], len_idx): True}
    cv = cond_vn if cond_vn is not None else "vc"
    return check_guard_overflow(f, cmp, len_idx, cv, sink_on_true, capacity, width, len_idx_map)


class TestMultistepBoundFolding:
    def test_two_step_add(self):
        extra = [
            op(0, "COPY", out="v_base", ins=[const(128)]),
            op(1, "INT_ADD", out="vbound", ins=[vn("v_base"), const(128)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is not None
        assert r["guard_const"] == 256

    def test_three_step_add(self):
        extra = [
            op(0, "COPY", out="va", ins=[const(64)]),
            op(1, "INT_ADD", out="vb", ins=[vn("va"), const(64)]),
            op(2, "INT_ADD", out="vbound", ins=[vn("vb"), const(128)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is not None
        assert r["guard_const"] == 256

    def test_sub_chain(self):
        extra = [
            op(0, "COPY", out="v_big", ins=[const(512)]),
            op(1, "INT_SUB", out="vbound", ins=[vn("v_big"), const(256)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is not None
        assert r["guard_const"] == 256

    def test_mult_chain(self):
        extra = [
            op(0, "COPY", out="v_factor", ins=[const(32)]),
            op(1, "INT_MULT", out="vbound", ins=[vn("v_factor"), const(8)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is not None
        assert r["guard_const"] == 256

    def test_shift_chain(self):
        extra = [
            op(0, "COPY", out="v_base", ins=[const(64)]),
            op(1, "INT_LEFT", out="vbound", ins=[vn("v_base"), const(2)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is not None
        assert r["guard_const"] == 256

    def test_stops_at_load(self):
        """LOAD + constant exceeding capacity: partial fold proves wrong bound."""
        extra = [
            op(0, "LOAD", out="v_loaded", ins=[const(433, 8), vn("src")]),
            op(1, "INT_ADD", out="vbound", ins=[vn("v_loaded"), const(128)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is not None and r != "no_upper_bound"
        assert r["guard_const"] == 128

    def test_stops_at_load_within_capacity(self):
        """LOAD + small constant within capacity — guard assumed sufficient."""
        extra = [
            op(0, "LOAD", out="v_loaded", ins=[const(433, 8), vn("src")]),
            op(1, "INT_ADD", out="vbound", ins=[vn("v_loaded"), const(32)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is None

    def test_opaque_param_guard_acknowledged(self):
        """INT_ADD(param, const) — partial fold gives const; within capacity."""
        extra = [
            op(0, "INT_ADD", out="vbound", ins=[vn("param_1"), const(0x10)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        # Partial constant 16 <= 64: guard acknowledged, not mislabelled unguarded
        assert r is None

    def test_opaque_call_guard_acknowledged(self):
        """INT_ADD(CALL_return, const) — partial fold within capacity."""
        extra = [
            op(0, "CALL", out="v_ret", ins=[const(0x1000, 8)]),
            op(1, "INT_ADD", out="vbound", ins=[vn("v_ret"), const(64)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is None

    def test_opaque_mult_returns_no_bound(self):
        """INT_MULT(LOAD, const) — opaque variable, no concrete bound."""
        extra = [
            op(0, "LOAD", out="v_loaded", ins=[const(433, 8), vn("src")]),
            op(1, "INT_MULT", out="vbound", ins=[vn("v_loaded"), const(8)]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r == "no_upper_bound"

    def test_transparent_cast(self):
        extra = [
            op(0, "COPY", out="v_raw", ins=[const(256)]),
            op(1, "CAST", out="vbound", ins=[vn("v_raw")]),
        ]
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), vn("vbound")],
            0,
            True,
            64,
            extra_ops=extra,
            cond_vn="vc",
        )
        assert r is not None
        assert r["guard_const"] == 256


class TestZeroBaseFolding:
    """bounds.py: a variable base that folds to 0 must stay 0, not misfold to
    the other constant (the old ``if base else const_val`` guard conflated a
    legitimate zero base with "no base")."""

    def _bound(self, arith, shift_or_factor):
        f = mkfunc(
            ops=[
                op(0, "COPY", out="vbase", ins=[const(0)]),  # folds to 0
                op(1, arith, out="vbound", ins=[vn("vbase"), const(shift_or_factor)]),
                op(2, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("vbound")]),
            ]
        )
        return bound_operand_const(f, f.ops[2], 1)

    def test_mult_zero_base(self):
        # old (buggy): 0 * 8 misfolded to 8; correct: 0
        assert self._bound("INT_MULT", 8) == 0

    def test_left_shift_zero_base(self):
        assert self._bound("INT_LEFT", 2) == 0

    def test_right_shift_zero_base(self):
        assert self._bound("INT_RIGHT", 2) == 0

    def test_nonzero_base_still_folds(self):
        f = mkfunc(
            ops=[
                op(0, "COPY", out="vbase", ins=[const(32)]),
                op(1, "INT_MULT", out="vbound", ins=[vn("vbase"), const(8)]),
                op(2, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("vbound")]),
            ]
        )
        assert bound_operand_const(f, f.ops[2], 1) == 256
