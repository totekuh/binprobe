"""Tests for signed-guard range behavior in the solver.

Signed lower-bound guards (INT_SLESS(const, len)) admit the full positive range
up to 0x7FFFFFFF. The solver returns ``"no_upper_bound"`` for these because the
guard provides no meaningful upper bound on the copy length.

Signed upper-bound guards (INT_SLESS(len, const)) allow negative values to bypass
the guard (signed-wrap), producing max_len near bv_max. These are real findings
but the checker-level wrap-artifact safety net demotes them when the gap is huge.
"""

from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.solving.solver import check_guard_overflow


def _len_idx_map_for(cmp_seq, len_operand_idx):
    return {(cmp_seq, len_operand_idx): True}


def _check(opc, ins, len_idx, sink_on_true, capacity, width=32, extra_ops=None):
    ops = list(extra_ops or [])
    cmp = op(len(ops), opc, out="vc", ins=ins)
    ops.append(cmp)
    f = mkfunc(ops=ops)
    lim = _len_idx_map_for(cmp["seq"], len_idx)
    return check_guard_overflow(f, cmp, len_idx, "vc", sink_on_true, capacity, width, lim)


class TestSignedLowerBound:
    """Signed lower-bound guards return no_upper_bound."""

    def test_sless_lower_bound(self):
        """INT_SLESS(0xEB, len), sink_on_true — lower bound only."""
        r = _check("INT_SLESS", [const(0xEB), vn("len")], 1, True, 1)
        assert r == "no_upper_bound"

    def test_sless_small_const_lower_bound(self):
        """INT_SLESS(1, len) — admits up to exactly 0x7FFFFFFF."""
        r = _check("INT_SLESS", [const(1), vn("len")], 1, True, 4)
        assert r == "no_upper_bound"

    def test_slessequal_lower_bound(self):
        """INT_SLESSEQUAL(0x80, len) — signed lower bound."""
        r = _check("INT_SLESSEQUAL", [const(0x80), vn("len")], 1, True, 4)
        assert r == "no_upper_bound"


class TestSignedUpperBound:
    """Signed upper-bound guards produce results (signed-wrap detection)."""

    def test_signed_upper_bound_reports_wrap(self):
        """INT_SLESS(len, 0x200) — signed upper bound admits negative values.

        Signed-wrap: len < 0x200 signed lets 0xFFFFFFFF (-1) through.
        This is a real finding, not no_upper_bound.
        """
        r = _check("INT_SLESS", [vn("len"), const(0x200)], 0, True, 0x100)
        assert r is not None
        assert r != "no_upper_bound"
        assert r["signed"] is True

    def test_signed_tight_guard_still_wraps(self):
        """INT_SLESS(len, 5) with capacity 4 — signed-wrap bypasses."""
        r = _check("INT_SLESS", [vn("len"), const(5)], 0, True, 4)
        assert r is not None
        assert r != "no_upper_bound"
        assert r["signed"] is True


class TestMaximizeIsUnsigned:
    """Pin the load-bearing z3 assumption that ``Optimize.maximize`` on a
    bitvector maximizes the UNSIGNED value.

    The signed-wrap detection and the no_upper_bound test both rely on it: a
    signed upper-bound guard (``len <s 100``) admits every negative value, and
    the largest *unsigned* value among those is 0xFFFFFFFF. If z3 ever
    maximized the signed interpretation instead, the solver would have to force
    an explicit unsigned objective.
    """

    def test_maximize_unconstrained_signed_guard_is_full_range(self):
        from z3 import BitVec, BitVecVal, Optimize
        from z3 import sat as z3_sat

        x = BitVec("x", 32)
        opt = Optimize()
        opt.add(x < BitVecVal(100, 32))  # signed less-than (z3 `<` is signed)
        opt.maximize(x)
        assert opt.check() == z3_sat
        # Signed guard admits negatives; unsigned max among them is 0xFFFFFFFF.
        assert opt.model()[x].as_long() == 0xFFFFFFFF
