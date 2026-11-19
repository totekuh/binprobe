"""Direct unit tests for the guard-reasoning module (``pcode.guards``).

The detector e2e suite drives these functions end-to-end, but the pure reasoning
— the bound-constant def-chain walk, the condition propagation through
``BOOL_NEGATE`` / transparent copies / ``AND`` / ``OR``, and the upper-vs-lower
bound resolution — is pinned here at unit level so a regression surfaces in the
fast suite rather than only in Docker or on a real driver.

Every ``Func`` is built in memory; no Ghidra, Docker or binary is needed.
"""

from sem_boundcheck.pcode.guards import (
    bound_const,
    compare_ops,
    compares_on_condition,
    condition_compares,
    plausible_guard,
    resolve_max_len,
)
from sem_boundcheck.pcode.model import Func

# --- builders ------------------------------------------------------------- #


def vn(v, size=None):
    d = {"vn": v}
    if size is not None:
        d["size"] = size
    return d


def const(c, size=4):
    return {"const": c, "size": size}


def op(seq, opc, out=None, ins=()):
    d = {"seq": seq, "op": opc, "inputs": [dict(i) for i in ins]}
    if out is not None:
        d["output"] = {"vn": out}
    return d


def mkfunc(ops=()):
    return Func.from_dict(
        {
            "schema_version": 7,
            "function": "t",
            "entry": "00001000",
            "ops": list(ops),
            "varnodes": [],
            "blocks": [],
            "calls": [],
            "locals": [],
            "rodata": [],
        }
    )


def _cmp(ins, opc="INT_LESSEQUAL"):
    """A standalone compare op (not placed in a func) for operand-index tests."""
    return op(0, opc, out="vc", ins=ins)


# --- plausible_guard ------------------------------------------------------ #


class TestPlausibleGuard:
    def test_in_range(self):
        assert plausible_guard(128) is True
        assert plausible_guard(16) is True
        assert plausible_guard(0x1000000) is True

    def test_below_floor(self):
        assert plausible_guard(8) is False  # below GUARD_MIN

    def test_above_ceiling(self):
        assert plausible_guard(0x1000001) is False  # above GUARD_MAX

    def test_bitmask_rejected(self):
        # A huge mask-like constant is not a magnitude bound.
        assert plausible_guard(0xFFF00000) is False


# --- compare_ops ---------------------------------------------------------- #


class TestCompareOps:
    def test_filters_only_compares(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="a", ins=[const(1)]),
                op(1, "INT_LESS", out="b", ins=[vn("x"), const(4)]),
                op(2, "INT_SLESSEQUAL", out="c", ins=[vn("y"), const(8)]),
                op(3, "COPY", out="d", ins=[vn("b")]),
            ]
        )
        got = {o["op"] for o in compare_ops(f)}
        assert got == {"INT_LESS", "INT_SLESSEQUAL"}


# --- bound_const ---------------------------------------------------------- #


class TestBoundConst:
    def test_direct_const_on_bound_operand(self):
        f = mkfunc()
        cmp = _cmp([vn("len"), const(128)])
        assert bound_const(f, cmp, 1) == 128

    def test_bound_via_arith_chain_is_harvested(self):
        # bound operand = INT_ADD(x, 0x200): the addend is a genuine magnitude.
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="b", ins=[vn("x"), const(0x200)]),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("b")]),
            ]
        )
        cmp = f.ops[1]
        assert bound_const(f, cmp, 1) == 0x200

    def test_const_through_non_arith_op_not_harvested(self):
        # bound operand = COPY(0x200): COPY is not value-arithmetic, so the
        # constant is an address/immediate, never a bound.
        f = mkfunc(
            ops=[
                op(0, "COPY", out="b", ins=[const(0x200)]),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("b")]),
            ]
        )
        cmp = f.ops[1]
        assert bound_const(f, cmp, 1) is None

    def test_nested_chain_and_revisit(self):
        # b = s + s, s = y - 0x300: forces the varnode-push path and a revisit
        # of the shared operand ``s`` (the dedup guard).
        f = mkfunc(
            ops=[
                op(0, "INT_SUB", out="s", ins=[vn("y"), const(0x300)]),
                op(1, "INT_ADD", out="b", ins=[vn("s"), vn("s")]),
                op(2, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("b")]),
            ]
        )
        cmp = f.ops[2]
        assert bound_const(f, cmp, 1) == 0x300

    def test_largest_plausible_wins(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="b", ins=[const(0x100), const(0x400)]),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("b")]),
            ]
        )
        cmp = f.ops[1]
        assert bound_const(f, cmp, 1) == 0x400

    def test_bound_idx_out_of_range(self):
        f = mkfunc()
        cmp = _cmp([vn("len")])  # single operand
        assert bound_const(f, cmp, 1) is None

    def test_no_plausible_const_returns_none(self):
        f = mkfunc()
        cmp = _cmp([vn("len"), const(4)])  # 4 is below GUARD_MIN
        assert bound_const(f, cmp, 1) is None


# --- condition_compares --------------------------------------------------- #


class TestConditionCompares:
    def _with_cmps(self, *extra, n_cmps=2):
        """Func with ``n_cmps`` compares (outputs cmp0..) plus extra ops."""
        ops = [
            op(i, "INT_LESS", out=f"cmp{i}", ins=[vn(f"l{i}"), const(16 + i)])
            for i in range(n_cmps)
        ]
        ops.extend(extra)
        for i, o in enumerate(ops):
            o["seq"] = i
        return mkfunc(ops=ops)

    def test_undefined_condition_contributes_nothing(self):
        f = self._with_cmps(n_cmps=0)
        assert condition_compares(f, "no_such_vn", True) == []

    def test_bare_compare(self):
        f = self._with_cmps(n_cmps=1)
        out = condition_compares(f, "cmp0", True)
        assert [(o["op"], t) for (o, t) in out] == [("INT_LESS", True)]

    def test_bool_negate_flips_sense(self):
        f = self._with_cmps(op(1, "BOOL_NEGATE", out="nc", ins=[vn("cmp0")]), n_cmps=1)
        out = condition_compares(f, "nc", True)
        assert len(out) == 1
        o, t = out[0]
        assert o["op"] == "INT_LESS" and t is False

    def test_transparent_copy_passthrough(self):
        f = self._with_cmps(op(1, "COPY", out="cc", ins=[vn("cmp0")]), n_cmps=1)
        out = condition_compares(f, "cc", True)
        assert len(out) == 1 and out[0][1] is True

    def test_transparent_cast_passthrough(self):
        f = self._with_cmps(op(1, "CAST", out="cc", ins=[vn("cmp0")]), n_cmps=1)
        out = condition_compares(f, "cc", False)
        assert len(out) == 1 and out[0][1] is False

    def test_and_on_true_side_yields_both(self):
        f = self._with_cmps(op(2, "INT_AND", out="ab", ins=[vn("cmp0"), vn("cmp1")]))
        out = condition_compares(f, "ab", True)
        assert {t for (_o, t) in out} == {True}
        assert {o["output"]["vn"] for (o, _t) in out} == {"cmp0", "cmp1"}

    def test_or_on_false_side_yields_both(self):
        f = self._with_cmps(op(2, "INT_OR", out="ab", ins=[vn("cmp0"), vn("cmp1")]))
        out = condition_compares(f, "ab", False)
        assert {t for (_o, t) in out} == {False}
        assert {o["output"]["vn"] for (o, _t) in out} == {"cmp0", "cmp1"}

    def test_or_on_true_side_contributes_nothing(self):
        # OR true: neither disjunct is pinned — conservative, no claim.
        f = self._with_cmps(op(2, "INT_OR", out="ab", ins=[vn("cmp0"), vn("cmp1")]))
        assert condition_compares(f, "ab", True) == []

    def test_and_on_false_side_contributes_nothing(self):
        f = self._with_cmps(op(2, "INT_AND", out="ab", ins=[vn("cmp0"), vn("cmp1")]))
        assert condition_compares(f, "ab", False) == []

    def test_shared_subcondition_visited_once(self):
        # AND(cmp0, cmp0): the repeated operand must be deduped, not double-counted.
        f = self._with_cmps(
            op(1, "INT_AND", out="ab", ins=[vn("cmp0"), vn("cmp0")]), n_cmps=1
        )
        out = condition_compares(f, "ab", True)
        assert len(out) == 1 and out[0][0]["output"]["vn"] == "cmp0"


# --- resolve_max_len ------------------------------------------------------ #


class TestResolveMaxLen:
    def test_len_left_true_inclusive(self):
        # len <= bound, sink on true -> max == bound, inclusive.
        r = resolve_max_len({"op": "INT_LESSEQUAL"}, 0, True, 128)
        assert r == (128, False, True)

    def test_len_left_true_exclusive(self):
        # len < bound, sink on true -> max == bound-1.
        r = resolve_max_len({"op": "INT_LESS"}, 0, True, 128)
        assert r == (127, False, False)

    def test_len_left_false_is_lower_bound(self):
        # NOT(len R bound) on the sink path -> lower bound -> no overflow.
        assert resolve_max_len({"op": "INT_LESSEQUAL"}, 0, False, 128) is None

    def test_len_right_true_is_lower_bound(self):
        # bound R len, sink on true -> lower bound on len.
        assert resolve_max_len({"op": "INT_LESS"}, 1, True, 128) is None

    def test_len_right_false_upper_bound(self):
        # NOT(bound < len) == len <= bound: inclusive upper bound, max == bound.
        r = resolve_max_len({"op": "INT_LESS"}, 1, False, 128)
        assert r == (128, False, True)

    def test_len_right_false_le_becomes_exclusive(self):
        # NOT(bound <= len) == len < bound: exclusive, max == bound-1.
        r = resolve_max_len({"op": "INT_LESSEQUAL"}, 1, False, 128)
        assert r == (127, False, False)

    def test_signed_flag_propagates(self):
        r = resolve_max_len({"op": "INT_SLESSEQUAL"}, 0, True, 64)
        assert r == (64, True, True)


# --- compares_on_condition ------------------------------------------------ #


class TestComparesOnCondition:
    def test_filters_to_sliced_compares(self):
        # AND(cmp0, cmp1) but only cmp0's output is in the sliced condition.
        ops = [
            op(0, "INT_LESS", out="cmp0", ins=[vn("l0"), const(16)]),
            op(1, "INT_LESS", out="cmp1", ins=[vn("l1"), const(32)]),
            op(2, "INT_AND", out="ab", ins=[vn("cmp0"), vn("cmp1")]),
        ]
        f = mkfunc(ops=ops)
        got = compares_on_condition([], {"cmp0"}, f, "ab", True)
        assert len(got) == 1
        assert got[0][0]["output"]["vn"] == "cmp0"
