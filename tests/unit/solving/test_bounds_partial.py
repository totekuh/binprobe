"""Direct unit tests for _fold_const_partial and partial_bound_const.

Covers edge cases: empty phi, all-constant phi, mixed phi, nested phi,
opaque ADD/SUB/MULT/SHIFT, transparent ops, bare terminals, cycles,
and partial_bound_const routing.
"""

from binprobe.pcode.solving.bounds import _fold_const_partial, partial_bound_const

from .._pcode_builders import const, mkfunc, op, vn

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _func_with(*ops_list):
    return mkfunc(ops=ops_list)


def _partial(func, vn_id):
    return _fold_const_partial(func, vn_id, set())


# ---------------------------------------------------------------------------
# _fold_const_partial — MULTIEQUAL (phi) cases
# ---------------------------------------------------------------------------


class TestPartialFoldPhi:
    def test_empty_phi_returns_zero(self):
        f = _func_with(op(0, "MULTIEQUAL", out="vphi", ins=[]))
        assert _partial(f, "vphi") == 0

    def test_all_constant_phi_returns_min(self):
        f = _func_with(
            op(0, "MULTIEQUAL", out="vphi", ins=[const(100), const(50), const(200)]),
        )
        assert _partial(f, "vphi") == 50

    def test_single_constant_phi(self):
        f = _func_with(
            op(0, "MULTIEQUAL", out="vphi", ins=[const(42)]),
        )
        assert _partial(f, "vphi") == 42

    def test_mixed_phi_load_and_constant(self):
        # MULTIEQUAL(LOAD, 30) — LOAD is opaque → 0, min(0, 30) = 0
        f = _func_with(
            op(0, "LOAD", out="vload", ins=[const(0), vn("addr")]),
            op(1, "MULTIEQUAL", out="vphi", ins=[vn("vload"), const(30)]),
        )
        assert _partial(f, "vphi") == 0

    def test_mixed_phi_load_and_zero(self):
        # MULTIEQUAL(LOAD, 0) — both paths give 0
        f = _func_with(
            op(0, "LOAD", out="vload", ins=[const(0), vn("addr")]),
            op(1, "MULTIEQUAL", out="vphi", ins=[vn("vload"), const(0)]),
        )
        assert _partial(f, "vphi") == 0

    def test_phi_with_opaque_vn_no_def(self):
        # MULTIEQUAL(opaque_no_def, 10) — opaque has no def op → 0, min(0, 10) = 0
        f = _func_with(
            op(0, "MULTIEQUAL", out="vphi", ins=[vn("opaque"), const(10)]),
        )
        assert _partial(f, "vphi") == 0

    def test_phi_with_no_vn_input(self):
        # MULTIEQUAL(const(5), {input with no vn key}) — missing vn → 0
        bare_input = {"size": 4}  # no "vn" or "const"
        f = _func_with(
            op(0, "MULTIEQUAL", out="vphi", ins=[const(5), bare_input]),
        )
        assert _partial(f, "vphi") == 0

    def test_nested_phi(self):
        # phi(phi(0, LOAD), 10) → inner min=0, outer min=min(0, 10)=0
        f = _func_with(
            op(0, "LOAD", out="vload", ins=[const(0), vn("addr")]),
            op(1, "MULTIEQUAL", out="inner", ins=[const(0), vn("vload")]),
            op(2, "MULTIEQUAL", out="outer", ins=[vn("inner"), const(10)]),
        )
        assert _partial(f, "outer") == 0

    def test_nested_phi_all_constant(self):
        # phi(phi(5, 20), 10) → inner min=5, outer min=min(5, 10)=5
        f = _func_with(
            op(0, "MULTIEQUAL", out="inner", ins=[const(5), const(20)]),
            op(1, "MULTIEQUAL", out="outer", ins=[vn("inner"), const(10)]),
        )
        assert _partial(f, "outer") == 5

    def test_phi_plus_constant(self):
        # INT_ADD(phi(0, LOAD), 0x92a) — the mt_wifi.ko pattern
        f = _func_with(
            op(0, "LOAD", out="vload", ins=[const(0), vn("addr")]),
            op(1, "COPY", out="vzero", ins=[const(0)]),
            op(2, "MULTIEQUAL", out="vphi", ins=[vn("vload"), vn("vzero")]),
            op(3, "INT_ADD", out="vbound", ins=[vn("vphi"), const(0x92A)]),
        )
        assert _partial(f, "vbound") == 0x92A


# ---------------------------------------------------------------------------
# _fold_const_partial — arithmetic ops with opaque variables
# ---------------------------------------------------------------------------


class TestPartialFoldArithmetic:
    def test_add_opaque_returns_constant(self):
        # INT_ADD(opaque, 200) → 0 + 200 = 200
        f = _func_with(op(0, "INT_ADD", out="v", ins=[vn("opaque"), const(200)]))
        assert _partial(f, "v") == 200

    def test_add_opaque_first(self):
        # INT_ADD(200, opaque) → 200 + 0 = 200 (const_is_first doesn't matter for ADD)
        f = _func_with(op(0, "INT_ADD", out="v", ins=[const(200), vn("opaque")]))
        assert _partial(f, "v") == 200

    def test_add_known_base(self):
        # INT_ADD(COPY(10), 200) → 10 + 200 = 210
        f = _func_with(
            op(0, "COPY", out="vbase", ins=[const(10)]),
            op(1, "INT_ADD", out="v", ins=[vn("vbase"), const(200)]),
        )
        assert _partial(f, "v") == 210

    def test_add_no_constant(self):
        # INT_ADD(opaque1, opaque2) — no constant at all → 0
        f = _func_with(op(0, "INT_ADD", out="v", ins=[vn("a"), vn("b")]))
        assert _partial(f, "v") == 0

    def test_sub_opaque_returns_zero(self):
        # INT_SUB(256, opaque) — opaque var, exact fold fails → 0 (not 256!)
        f = _func_with(op(0, "INT_SUB", out="v", ins=[const(256), vn("opaque")]))
        assert _partial(f, "v") == 0

    def test_sub_opaque_var_first_returns_zero(self):
        # INT_SUB(opaque, 10) — opaque var, exact fold fails → 0
        f = _func_with(op(0, "INT_SUB", out="v", ins=[vn("opaque"), const(10)]))
        assert _partial(f, "v") == 0

    def test_sub_known_base(self):
        # INT_SUB(256, COPY(10)) — base IS known → 256 - 10 = 246
        f = _func_with(
            op(0, "COPY", out="vbase", ins=[const(10)]),
            op(1, "INT_SUB", out="v", ins=[const(256), vn("vbase")]),
        )
        assert _partial(f, "v") == 246

    def test_mult_opaque_returns_zero(self):
        # INT_MULT(opaque, 8) — opaque var → 0
        f = _func_with(op(0, "INT_MULT", out="v", ins=[vn("opaque"), const(8)]))
        assert _partial(f, "v") == 0

    def test_mult_known_base(self):
        # INT_MULT(COPY(5), 8) — base known → 40
        f = _func_with(
            op(0, "COPY", out="vbase", ins=[const(5)]),
            op(1, "INT_MULT", out="v", ins=[vn("vbase"), const(8)]),
        )
        assert _partial(f, "v") == 40

    def test_left_shift_opaque_returns_zero(self):
        f = _func_with(op(0, "INT_LEFT", out="v", ins=[vn("opaque"), const(3)]))
        assert _partial(f, "v") == 0

    def test_left_shift_known_base(self):
        f = _func_with(
            op(0, "COPY", out="vbase", ins=[const(4)]),
            op(1, "INT_LEFT", out="v", ins=[vn("vbase"), const(3)]),
        )
        assert _partial(f, "v") == 32

    def test_right_shift_opaque_returns_zero(self):
        f = _func_with(op(0, "INT_RIGHT", out="v", ins=[vn("opaque"), const(2)]))
        assert _partial(f, "v") == 0

    def test_right_shift_known_base(self):
        f = _func_with(
            op(0, "COPY", out="vbase", ins=[const(64)]),
            op(1, "INT_RIGHT", out="v", ins=[vn("vbase"), const(2)]),
        )
        assert _partial(f, "v") == 16

    def test_foldable_no_constant_operand(self):
        # INT_ADD(opaque1, opaque2) — no const_val found → 0
        f = _func_with(op(0, "INT_ADD", out="v", ins=[vn("a"), vn("b")]))
        assert _partial(f, "v") == 0

    def test_foldable_const_only_no_var(self):
        # INT_ADD(42, {no vn}) → const_val=42, var_vn=None → returns 42
        bare = {"size": 4}
        f = _func_with(op(0, "INT_ADD", out="v", ins=[const(42), bare]))
        assert _partial(f, "v") == 42


# ---------------------------------------------------------------------------
# _fold_const_partial — transparent ops
# ---------------------------------------------------------------------------


class TestPartialFoldTransparent:
    def test_copy_constant(self):
        f = _func_with(op(0, "COPY", out="v", ins=[const(99)]))
        assert _partial(f, "v") == 99

    def test_copy_opaque(self):
        # COPY(opaque) — follows through, opaque has no def → 0
        f = _func_with(op(0, "COPY", out="v", ins=[vn("opaque")]))
        assert _partial(f, "v") == 0

    def test_zext_constant(self):
        f = _func_with(op(0, "INT_ZEXT", out="v", ins=[const(50)]))
        assert _partial(f, "v") == 50

    def test_sext_through_chain(self):
        # SEXT(COPY(7)) → 7
        f = _func_with(
            op(0, "COPY", out="inner", ins=[const(7)]),
            op(1, "INT_SEXT", out="v", ins=[vn("inner")]),
        )
        assert _partial(f, "v") == 7

    def test_transparent_no_inputs(self):
        f = _func_with(op(0, "COPY", out="v", ins=[]))
        assert _partial(f, "v") == 0


# ---------------------------------------------------------------------------
# _fold_const_partial — bare terminals
# ---------------------------------------------------------------------------


class TestPartialFoldTerminals:
    def test_load_returns_zero(self):
        f = _func_with(op(0, "LOAD", out="v", ins=[const(0), vn("addr")]))
        assert _partial(f, "v") == 0

    def test_store_returns_zero(self):
        f = _func_with(op(0, "STORE", out="v", ins=[const(0), vn("a"), vn("b")]))
        assert _partial(f, "v") == 0

    def test_call_returns_zero(self):
        f = _func_with(op(0, "CALL", out="v", ins=[const(0x1000, 8)]))
        assert _partial(f, "v") == 0

    def test_ptradd_returns_zero(self):
        f = _func_with(op(0, "PTRADD", out="v", ins=[vn("base"), const(4), const(1)]))
        assert _partial(f, "v") == 0

    def test_no_def_op_returns_zero(self):
        # vn_id exists but has no defining op
        f = _func_with()
        assert _partial(f, "ghost") == 0

    def test_none_vn_returns_zero(self):
        f = _func_with()
        assert _partial(f, None) == 0

    def test_visited_cycle_returns_zero(self):
        # Pre-seed visited set to simulate cycle
        f = _func_with(op(0, "COPY", out="v", ins=[const(99)]))
        assert _fold_const_partial(f, "v", {"v"}) == 0


# ---------------------------------------------------------------------------
# partial_bound_const
# ---------------------------------------------------------------------------


class TestPartialBoundConst:
    def test_direct_constant_input(self):
        cmp_op = {"inputs": [vn("len"), const(128)]}
        f = _func_with()
        assert partial_bound_const(f, cmp_op, 1) == 128

    def test_variable_input_routes_to_partial(self):
        # Bound = INT_ADD(LOAD, 256)
        cmp_op = {"inputs": [vn("len"), vn("vbound")]}
        f = _func_with(
            op(0, "LOAD", out="vload", ins=[const(0), vn("addr")]),
            op(1, "INT_ADD", out="vbound", ins=[vn("vload"), const(256)]),
        )
        assert partial_bound_const(f, cmp_op, 1) == 256

    def test_bound_idx_out_of_range(self):
        cmp_op = {"inputs": [vn("len")]}
        f = _func_with()
        assert partial_bound_const(f, cmp_op, 5) is None

    def test_input_no_vn_no_const(self):
        cmp_op = {"inputs": [vn("len"), {"size": 4}]}
        f = _func_with()
        assert partial_bound_const(f, cmp_op, 1) is None

    def test_phi_bound(self):
        # Bound = INT_ADD(MULTIEQUAL(LOAD, 0), 0x92A) — the full mt_wifi pattern
        cmp_op = {"inputs": [vn("len"), vn("vbound")]}
        f = _func_with(
            op(0, "LOAD", out="vload", ins=[const(0), vn("addr")]),
            op(1, "COPY", out="vzero", ins=[const(0)]),
            op(2, "MULTIEQUAL", out="vphi", ins=[vn("vload"), vn("vzero")]),
            op(3, "INT_ADD", out="vbound", ins=[vn("vphi"), const(0x92A)]),
        )
        assert partial_bound_const(f, cmp_op, 1) == 0x92A

    def test_opaque_sub_returns_zero(self):
        cmp_op = {"inputs": [vn("len"), vn("vbound")]}
        f = _func_with(op(0, "INT_SUB", out="vbound", ins=[const(256), vn("x")]))
        assert partial_bound_const(f, cmp_op, 1) == 0
