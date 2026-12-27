"""Unit tests for the Z3 solver-based guard reasoning (``pcode.solver``).

Each test builds a minimal Func with one compare, calls ``check_guard_overflow``
directly, and asserts the solver result. No Ghidra, Docker or binary needed.
"""

from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.solving.solver import (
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

    def test_small_values_accepted(self):
        assert plausible_guard(8) is True
        assert plausible_guard(1) is True

    def test_zero_rejected(self):
        assert plausible_guard(0) is False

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
        return check_guard_overflow(f, cmp, len_idx, cv, sink_on_true, capacity, width, lim)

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
        assert r == "no_upper_bound"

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

    # --- no constant on bound side → no evidence of upper bound ---
    def test_no_bound_constant(self):
        r = self._check("INT_LESSEQUAL", [vn("len"), vn("unknown_bound")], 0, True, 64)
        assert r == "no_upper_bound"

    # --- implausible guard constant → conservative None (constant exists) ---
    def test_implausible_bitmask_constant(self):
        r = self._check("INT_LESSEQUAL", [vn("len"), const(0xFFF00000)], 0, True, 64)
        assert r is None

    # --- transparent COPY passthrough (line 101) ---
    def test_copy_wrapping_compare(self):
        # COPY(cmp_output) fed to the CBRANCH condition. The solver should see
        # through the COPY and encode the underlying compare.
        extra = [
            op(0, "INT_LESSEQUAL", out="vc_raw", ins=[vn("len"), const(128)]),
            op(1, "COPY", out="vc_copy", ins=[vn("vc_raw")]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(0, 0)
        r = check_guard_overflow(f, f.ops[0], 0, "vc_copy", True, 64, 32, lim)
        assert r is not None
        assert r["guard_const"] == 128

    # --- OR with two encodable length compares (line 123) ---
    def test_or_both_disjuncts_encodable(self):
        # BOOL_OR(len <= 64, len <= 256), sink on true. Both disjuncts have len.
        # The OR is satisfied by either; the solver finds sat with witness > 16.
        extra = [
            op(0, "INT_LESSEQUAL", out="c1", ins=[vn("len"), const(64)]),
            op(1, "INT_LESSEQUAL", out="c2", ins=[vn("len"), const(256)]),
            op(2, "BOOL_OR", out="ob", ins=[vn("c1"), vn("c2")]),
        ]
        f = mkfunc(ops=extra)
        lim = {(0, 0): True, (1, 0): True}
        r = check_guard_overflow(f, f.ops[0], 0, "ob", True, 16, 32, lim)
        assert r is not None
        # OR takes the wider bound — solver can find witness up to 256.
        assert r["witness"] > 16

    # --- signed compare with len_idx=1 (line 143) ---
    def test_signed_compare_len_on_right(self):
        # INT_SLESSEQUAL(bound, len): signed bound <= len, sink on FALSE.
        # NOT(bound <= len) → len < bound (signed). With bound = 128, capacity 64,
        # a negative length wraps to huge unsigned → sat.
        r = self._check("INT_SLESSEQUAL", [const(128), vn("len")], 1, False, 64)
        assert r is not None
        assert r["signed"] is True

    # --- bound via arith chain (lines 178-183) ---
    def test_bound_via_arith_chain(self):
        # Bound operand = INT_ADD(x, 0x200) where x is opaque (no def op).
        # Partial fold recovers the constant addend (0x200 = 512). Since
        # 512 > capacity (64), the guard is provably insufficient.
        extra = [
            op(0, "INT_ADD", out="vbound", ins=[vn("x"), const(0x200)]),
            op(1, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("vbound")]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(1, 0)
        r = check_guard_overflow(f, f.ops[1], 0, "vc", True, 64, 32, lim)
        assert r is not None and r != "no_upper_bound"
        assert r["guard_const"] == 0x200
        assert r["max_len"] == 0x200

    def test_bound_via_arith_chain_no_const(self):
        # Bound operand = INT_ADD(x, y) where BOTH inputs are opaque.
        # No constant recoverable at all — no_upper_bound.
        extra = [
            op(0, "INT_ADD", out="vbound", ins=[vn("x"), vn("y")]),
            op(1, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("vbound")]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(1, 0)
        r = check_guard_overflow(f, f.ops[1], 0, "vc", True, 64, 32, lim)
        assert r == "no_upper_bound"

    def test_bound_via_arith_chain_with_known_base(self):
        # Bound operand = INT_ADD(COPY(0x100), 0x200) — base IS known.
        # Folds to 0x300, real guard constant.
        extra = [
            op(0, "COPY", out="x", ins=[const(0x100)]),
            op(1, "INT_ADD", out="vbound", ins=[vn("x"), const(0x200)]),
            op(2, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("vbound")]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(2, 0)
        r = check_guard_overflow(f, f.ops[2], 0, "vc", True, 64, 32, lim)
        assert r is not None
        assert r["guard_const"] == 0x300

    def test_phi_bound_exceeds_capacity(self):
        # Bound = INT_ADD(MULTIEQUAL(LOAD_val, 0), 0x92A).
        # Partial fold: min(LOAD=0, 0) + 0x92A = 2346. Capacity = 2048.
        # Guard provably insufficient (the mt_wifi.ko pattern).
        extra = [
            op(0, "LOAD", out="vload", ins=[const(0), vn("addr")]),
            op(1, "COPY", out="vzero", ins=[const(0)]),
            op(2, "MULTIEQUAL", out="vphi", ins=[vn("vload"), vn("vzero")]),
            op(3, "INT_ADD", out="vbound", ins=[vn("vphi"), const(0x92A)]),
            op(4, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("vbound")]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(4, 0)
        r = check_guard_overflow(f, f.ops[4], 0, "vc", True, 2048, 32, lim)
        assert r is not None and r != "no_upper_bound"
        assert r["guard_const"] == 0x92A
        assert r["max_len"] > 2048

    def test_phi_bound_within_capacity(self):
        # Bound = INT_ADD(MULTIEQUAL(LOAD_val, 0), 100). Capacity = 2048.
        # Partial fold: 100 <= 2048. Guard might be sufficient — acknowledge it.
        extra = [
            op(0, "LOAD", out="vload", ins=[const(0), vn("addr")]),
            op(1, "COPY", out="vzero", ins=[const(0)]),
            op(2, "MULTIEQUAL", out="vphi", ins=[vn("vload"), vn("vzero")]),
            op(3, "INT_ADD", out="vbound", ins=[vn("vphi"), const(100)]),
            op(4, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("vbound")]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(4, 0)
        r = check_guard_overflow(f, f.ops[4], 0, "vc", True, 2048, 32, lim)
        # Partial constant 100 is plausible, Z3 builds len <= 100, max=100 < 2048 → tight
        assert r is None


class TestConditionEdgeCases:
    """Defensive guard coverage — malformed or unusual inputs."""

    # --- AND/OR with a constant sub-input (lines 64, 111) ---
    def test_and_with_constant_sub_input(self):
        # BOOL_AND(const(1), cmp): the const sub-input has no vn, so it's skipped;
        # the cmp sub-input encodes normally. Result depends only on the compare.
        extra = [
            op(0, "INT_LESSEQUAL", out="c1", ins=[vn("len"), const(128)]),
            op(1, "BOOL_AND", out="ab", ins=[const(1), vn("c1")]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(0, 0)
        r = check_guard_overflow(f, f.ops[0], 0, "ab", True, 64, 32, lim)
        assert r is not None  # single encodable part passes through

    # --- condition varnode with no def_op (line 68) ---
    def test_condition_vn_no_def(self):
        # Condition varnode "ext" has no defining op in the function.
        f = mkfunc(
            ops=[
                op(0, "INT_LESSEQUAL", out="vc", ins=[vn("len"), const(128)]),
            ]
        )
        lim = _len_idx_map_for(0, 0)
        r = check_guard_overflow(f, f.ops[0], 0, "ext", True, 64, 32, lim)
        assert r is None

    # --- compare with < 2 inputs (line 76) ---
    def test_compare_with_one_input(self):
        f = mkfunc(
            ops=[
                op(0, "INT_LESSEQUAL", out="vc", ins=[vn("len")]),
            ]
        )
        lim = _len_idx_map_for(0, 0)
        r = check_guard_overflow(f, f.ops[0], 0, "vc", True, 64, 32, lim)
        assert r is None

    # --- both operands are length (ambiguous, line 81) ---
    def test_ambiguous_both_operands_are_length(self):
        f = mkfunc(
            ops=[
                op(0, "INT_LESSEQUAL", out="vc", ins=[vn("len"), const(128)]),
            ]
        )
        # Mark BOTH operands as length — ambiguous.
        lim = {(0, 0): True, (0, 1): True}
        r = check_guard_overflow(f, f.ops[0], 0, "vc", True, 64, 32, lim)
        assert r is None

    # --- AND/OR where nothing encodes (line 118) ---
    def test_and_no_encodable_parts(self):
        # BOOL_AND of two unknown ops (not compares, not transparent).
        extra = [
            op(0, "LOAD", out="a", ins=[const(0), vn("ptr1")]),
            op(1, "LOAD", out="b", ins=[const(0), vn("ptr2")]),
            op(2, "BOOL_AND", out="ab", ins=[vn("a"), vn("b")]),
            op(3, "INT_LESSEQUAL", out="vc", ins=[vn("len"), const(128)]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(3, 0)
        r = check_guard_overflow(f, f.ops[3], 0, "ab", True, 64, 32, lim)
        assert r is None

    # --- bound_idx out of range (line 156) ---
    def test_bound_idx_out_of_range(self):
        # Compare with only 1 input; bound_idx = 1 is out of range.
        f = mkfunc(
            ops=[
                op(0, "INT_LESSEQUAL", out="vc", ins=[vn("len")]),
            ]
        )
        lim = _len_idx_map_for(0, 0)
        r = check_guard_overflow(f, f.ops[0], 0, "vc", True, 64, 32, lim)
        assert r is None

    # --- BOOL_NEGATE of a constant input (line 64 — None vn_id) ---
    def test_negate_of_constant_input(self):
        # BOOL_NEGATE(const(1)): input_vn returns None for the const,
        # so the recursive _build_condition gets vn_id=None → returns None.
        extra = [
            op(0, "BOOL_NEGATE", out="neg", ins=[const(1)]),
            op(1, "INT_LESSEQUAL", out="vc", ins=[vn("len"), const(128)]),
        ]
        f = mkfunc(ops=extra)
        lim = _len_idx_map_for(1, 0)
        r = check_guard_overflow(f, f.ops[1], 0, "neg", True, 64, 32, lim)
        assert r is None
