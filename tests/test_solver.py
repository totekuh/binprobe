"""Unit tests for the Z3 solver-based guard reasoning (``pcode.solver``).

Each test builds a minimal Func with one compare, calls ``check_guard_overflow``
directly, and asserts the solver result. No Ghidra, Docker or binary needed.
"""

from _pcode_builders import const, mkfunc, op, vn

from sem_boundcheck.pcode.solver import (
    check_guard_overflow,
    compare_ops,
    plausible_guard,
)


def _len_idx_map_for(cmp_seq, len_operand_idx):
    """Helper: marks one operand of one compare as the length."""
    return {(cmp_seq, len_operand_idx): True}


class TestPlausibleGuard:
    def test_in_range(self):
        assert plausible_guard(128) is True
        assert plausible_guard(16) is True

    def test_below_floor(self):
        assert plausible_guard(8) is False

    def test_above_ceiling(self):
        assert plausible_guard(0x1000001) is False

    def test_bitmask_rejected(self):
        assert plausible_guard(0xFFF00000) is False


class TestCompareOps:
    def test_filters_only_compares(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="a", ins=[const(1)]),
                op(1, "INT_LESS", out="b", ins=[vn("x"), const(4)]),
                op(2, "INT_SLESSEQUAL", out="c", ins=[vn("y"), const(8)]),
            ]
        )
        got = {o["op"] for o in compare_ops(f)}
        assert got == {"INT_LESS", "INT_SLESSEQUAL"}


class TestCheckGuardOverflow:
    """Core solver tests — each exercises a different guard shape."""

    def _check(
        self,
        opc,
        ins,
        len_idx,
        sink_on_true,
        capacity,
        width=32,
        extra_ops=None,
        cond_vn=None,
    ):
        """Build a func with one compare and call the solver."""
        ops = list(extra_ops or [])
        cmp = op(len(ops), opc, out="vc", ins=ins)
        ops.append(cmp)
        f = mkfunc(ops=ops)
        lim = _len_idx_map_for(cmp["seq"], len_idx)
        cv = cond_vn if cond_vn is not None else "vc"
        return check_guard_overflow(
            f, cmp, len_idx, cv, sink_on_true, capacity, width, lim
        )

    # --- upper bound, sink on true ---
    def test_inclusive_upper_bound_over_capacity(self):
        # len <= 128, capacity 64 → sat
        r = self._check("INT_LESSEQUAL", [vn("len"), const(128)], 0, True, 64)
        assert r is not None
        assert r["guard_const"] == 128
        assert r["signed"] is False
        assert r["inclusive"] is True
        assert r["witness"] > 64

    def test_exclusive_boundary_at_capacity(self):
        # len < 129, capacity 128 → max admitted 128 == capacity → unsat
        r = self._check("INT_LESS", [vn("len"), const(129)], 0, True, 128)
        assert r is None

    def test_inclusive_at_capacity(self):
        # len <= 128, capacity 128 → max admitted 128 == capacity → unsat
        r = self._check("INT_LESSEQUAL", [vn("len"), const(128)], 0, True, 128)
        assert r is None

    # --- lower bound → filtered out (no upper bound on length) ---
    def test_lower_bound_guard(self):
        # 16 <= len (len is operand 1), sink on true → lower bound only.
        # The overflow IS real (n=17 passes and exceeds capacity 8), but the
        # guard doesn't constrain length from above — the solver's maximize
        # yields the full bitvector range. We filter these because there's no
        # meaningful "guard permits X" to report.
        r = self._check("INT_LESSEQUAL", [const(16), vn("len")], 1, True, 8)
        assert r is None

    # --- guard on false edge ---
    def test_guard_on_false_edge(self):
        # INT_LESS(64, len) i.e. 64 < len, sink on FALSE → NOT(64 < len) → len <= 64
        # Capacity 16 → sat, admitted max 64
        r = self._check("INT_LESS", [const(64), vn("len")], 1, False, 16)
        assert r is not None
        assert r["guard_const"] == 64
        assert r["witness"] > 16
        assert r["witness"] <= 64

    # --- signed guard wrap ---
    def test_signed_guard_wrap(self):
        # INT_SLESSEQUAL(len, 128): signed len <= 128, capacity 64.
        # A negative length like -1 (0xFFFFFFFF) passes signed <= 128 but
        # overflows as unsigned size_t.
        r = self._check("INT_SLESSEQUAL", [vn("len"), const(128)], 0, True, 64)
        assert r is not None
        assert r["signed"] is True
        # The witness might be a large unsigned value (from signed wrap).
        assert r["witness"] > 64

    # --- BOOL_NEGATE ---
    def test_negate_in_condition(self):
        # BOOL_NEGATE(INT_LESS(64, len)): NOT(64 < len) → len <= 64
        # Sink on true of the NEGATE. Capacity 16 → sat.
        extra = [
            op(0, "INT_LESS", out="vc_inner", ins=[const(64), vn("len")]),
            op(1, "BOOL_NEGATE", out="vc_neg", ins=[vn("vc_inner")]),
        ]
        f = mkfunc(ops=extra)
        cmp = f.ops[0]
        lim = _len_idx_map_for(0, 1)  # len is operand 1 of the compare
        r = check_guard_overflow(f, cmp, 1, "vc_neg", True, 16, 32, lim)
        assert r is not None
        assert r["witness"] > 16
        assert r["witness"] <= 64

    # --- AND condition ---
    def test_and_condition_tightens_bound(self):
        # AND(len <= 64, len <= 256): the tighter bound (64) should dominate.
        # Capacity 16 → sat, witness <= 64.
        extra = [
            op(0, "INT_LESSEQUAL", out="c1", ins=[vn("len"), const(64)]),
            op(1, "INT_LESSEQUAL", out="c2", ins=[vn("len"), const(256)]),
            op(2, "BOOL_AND", out="ab", ins=[vn("c1"), vn("c2")]),
        ]
        f = mkfunc(ops=extra)
        # Both compares have len on operand 0.
        lim = {(0, 0): True, (1, 0): True}
        r = check_guard_overflow(f, f.ops[0], 0, "ab", True, 16, 32, lim)
        assert r is not None
        assert r["witness"] <= 64  # AND tightens to the smaller bound

    # --- OR condition (true side — formerly conservative skip) ---
    def test_or_condition_true_side(self):
        # OR(len <= 64, flag != 0), sink on true. Capacity 16.
        # With flag unconstrained, the OR can be satisfied by flag != 0 alone,
        # admitting any length. But the solver's length is a free variable —
        # so it CAN find a length > 16 that satisfies the OR (via either branch).
        # This is an overflow the old code conservatively refused to claim.
        extra = [
            op(0, "INT_LESSEQUAL", out="c1", ins=[vn("len"), const(64)]),
            op(1, "INT_NOTEQUAL", out="c2", ins=[vn("flag"), const(0)]),
            op(2, "BOOL_OR", out="ob", ins=[vn("c1"), vn("c2")]),
        ]
        f = mkfunc(ops=extra)
        # Only c1 has len on its operand — c2 is a flag check.
        lim = {(0, 0): True}
        r = check_guard_overflow(f, f.ops[0], 0, "ob", True, 16, 32, lim)
        # The solver finds sat: flag != 0 makes the OR true for ANY length.
        # This correctly identifies that the OR doesn't bound length.
        assert r is not None

    # --- no constant on bound side → None ---
    def test_no_bound_constant(self):
        # INT_LESSEQUAL(len, varnode) with no recoverable constant → None
        r = self._check("INT_LESSEQUAL", [vn("len"), vn("unknown_bound")], 0, True, 64)
        assert r is None

    # --- implausible guard constant → None ---
    def test_implausible_bitmask_constant(self):
        r = self._check("INT_LESSEQUAL", [vn("len"), const(0xFFF00000)], 0, True, 64)
        assert r is None
