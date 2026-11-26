"""Unit tests for multi-step bound constant folding in _bound_operand_const."""

from _pcode_builders import const, mkfunc, op, vn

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
        assert r is not None
        assert r["guard_const"] == 128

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
