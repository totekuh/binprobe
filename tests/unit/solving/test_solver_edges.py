"""Solver edge-case tests — Phase 3 coverage gaps.

Five categories untested before this file:
  3.1  64-bit bitvectors
  3.2  Nested compound guards (AND-inside-OR, OR-inside-AND)
  3.3  Multiple compares in same branch
  3.4  Bound arithmetic beyond INT_ADD
  3.5  Signed exact-fit boundary
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.allocs import find_allocations
from binprobe.pcode.analysis.capacity import recover_capacity
from binprobe.pcode.analysis.dataflow import backward_slice
from binprobe.pcode.analysis.sinks import find_sinks
from binprobe.pcode.checkers import CheckContext
from binprobe.pcode.checkers.guard_capacity_mismatch import GuardCapacityMismatchChecker
from binprobe.pcode.ir.cfg import Dominators
from binprobe.pcode.ir.model import input_vn
from binprobe.pcode.solving.solver import (
    check_guard_overflow,
    compare_ops,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _check(
    opc,
    ins,
    len_idx,
    sink_on_true,
    capacity,
    width=32,
    extra_ops=None,
    cond_vn=None,
    len_idx_map=None,
):
    """Build a Func with one compare (after any extra_ops) and call the solver."""
    ops = list(extra_ops or [])
    cmp = op(len(ops), opc, out="vc", ins=ins)
    ops.append(cmp)
    f = mkfunc(ops=ops)
    if len_idx_map is None:
        len_idx_map = {(cmp["seq"], len_idx): True}
    cv = cond_vn if cond_vn is not None else "vc"
    return check_guard_overflow(f, cmp, len_idx, cv, sink_on_true, capacity, width, len_idx_map)


def _make_multi_ctx(ops, blocks, calls_list):
    """Full pipeline → CheckContext. For tests that need GuardCapacityMismatchChecker.check()."""
    f = mkfunc(ops=ops, blocks=blocks, calls=calls_list)
    sinks = find_sinks(f)
    assert sinks, "no sink found in fixture"
    sink = sinks[0]
    allocs = find_allocations(f)
    cap_result = recover_capacity(f, sink, allocs=allocs)
    capacity, cap_source, cap_conf, cap_detail = cap_result
    assert capacity is not None, "no capacity recovered"

    dom = Dominators(f)
    cmp_list = compare_ops(f)
    slice_cache: dict = {}

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        cached = slice_cache.get(key)
        if cached is None:
            cached, _ = backward_slice(f, start)
            slice_cache[key] = cached
        return cached

    len_vns = sliced(sink.length_vn)
    sink_block = f.block_of_seq.get(sink.seq)

    branches = []
    for fop in f.ops:
        if fop.get("op") != "CBRANCH":
            continue
        cbr_block = f.block_of_seq.get(fop["seq"])
        if cbr_block is None:
            continue
        inputs = fop.get("inputs", [])
        if len(inputs) < 2:
            continue
        cv = input_vn(inputs[1])
        if cv is None:
            continue
        succ = f.blocks_by_id.get(cbr_block, {}).get("succ", [])
        if len(succ) != 2:
            continue
        branches.append((cbr_block, succ[0], succ[1], cv))

    return CheckContext(
        func=f,
        sink=sink,
        capacity=capacity,
        cap_source=cap_source,
        cap_conf=cap_conf,
        cap_detail=cap_detail,
        len_vns=len_vns,
        sink_block=sink_block,
        width_bytes=sink.length_size or f.varnode_size(sink.length_vn) or 4,
        branches=branches,
        dom=dom,
        sliced=sliced,
        compare_list=cmp_list,
        alloc_line=0,
        length_multiplier=1,
    )


def _or_fixture(guard1, guard2, cap):
    """malloc(cap) + OR(len<=guard1, len<=guard2) + CBRANCH + memcpy."""
    return _make_multi_ctx(
        ops=[
            op(0, "CALL", out="vp", addr="1000"),
            op(1, "INT_LESSEQUAL", out="c1", ins=[vn("vn"), const(guard1)], addr="1004"),
            op(2, "INT_LESSEQUAL", out="c2", ins=[vn("vn"), const(guard2)], addr="1008"),
            op(3, "BOOL_OR", out="vc", ins=[vn("c1"), vn("c2")], addr="100c"),
            op(4, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="1010"),
            op(5, "CALL", addr="1014"),
        ],
        blocks=[
            blk(0, [], [2, 1], [0, 1, 2, 3, 4]),
            blk(1, [0], [], [5]),
            blk(2, [0], [], []),
        ],
        calls_list=_calls(
            [
                (0, "malloc", [const(cap)]),
                (5, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
            ]
        ),
    )


checker = GuardCapacityMismatchChecker()


# ---------------------------------------------------------------------------
# 3.1 — 64-bit bitvectors
# ---------------------------------------------------------------------------


class Test64BitBitvector:
    def test_overflow_64bit(self):
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), const(128, 8)],
            0,
            True,
            64,
            width=64,
        )
        assert r is not None
        assert r["guard_const"] == 128
        assert r["signed"] is False
        assert r["witness"] > 64

    def test_signed_wrap_64bit(self):
        r = _check(
            "INT_SLESSEQUAL",
            [vn("len"), const(128, 8)],
            0,
            True,
            64,
            width=64,
        )
        assert r is not None
        assert r["signed"] is True
        assert r["witness"] > 64

    def test_tight_guard_64bit(self):
        r = _check(
            "INT_LESSEQUAL",
            [vn("len"), const(128, 8)],
            0,
            True,
            128,
            width=64,
        )
        assert r is None


# ---------------------------------------------------------------------------
# 3.2 — Nested compound guards
# ---------------------------------------------------------------------------


class TestNestedCompoundGuards:
    def test_or_inside_and(self):
        # AND(OR(len<=64, len<=256), len<=128).  AND tightens: max = 128.
        extra = [
            op(0, "INT_LESSEQUAL", out="c1", ins=[vn("len"), const(64)]),
            op(1, "INT_LESSEQUAL", out="c2", ins=[vn("len"), const(256)]),
            op(2, "BOOL_OR", out="or_out", ins=[vn("c1"), vn("c2")]),
            op(3, "INT_LESSEQUAL", out="c3", ins=[vn("len"), const(128)]),
            op(4, "BOOL_AND", out="and_out", ins=[vn("or_out"), vn("c3")]),
        ]
        lim = {(0, 0): True, (1, 0): True, (3, 0): True}
        f = mkfunc(ops=extra)
        r = check_guard_overflow(f, f.ops[0], 0, "and_out", True, 16, 32, lim)
        assert r is not None
        assert r["witness"] <= 128
        assert r["witness"] > 16

    def test_and_inside_or(self):
        # OR(AND(len<=64, len<=128), len<=256).  OR loosens: max = 256.
        extra = [
            op(0, "INT_LESSEQUAL", out="c1", ins=[vn("len"), const(64)]),
            op(1, "INT_LESSEQUAL", out="c2", ins=[vn("len"), const(128)]),
            op(2, "BOOL_AND", out="and_out", ins=[vn("c1"), vn("c2")]),
            op(3, "INT_LESSEQUAL", out="c3", ins=[vn("len"), const(256)]),
            op(4, "BOOL_OR", out="or_out", ins=[vn("and_out"), vn("c3")]),
        ]
        lim = {(0, 0): True, (1, 0): True, (3, 0): True}
        f = mkfunc(ops=extra)
        r = check_guard_overflow(f, f.ops[0], 0, "or_out", True, 16, 32, lim)
        assert r is not None
        assert r["witness"] <= 256
        assert r["witness"] > 16

    def test_negate_or_inside_and(self):
        # AND(NOT(OR(len<32, len<64)), len<=256).
        # NOT flips the OR: len>=32 AND len>=64 → len>=64.
        # Then AND with len<=256 → range [64, 256].  Max = 256.
        extra = [
            op(0, "INT_LESS", out="c1", ins=[vn("len"), const(32)]),
            op(1, "INT_LESS", out="c2", ins=[vn("len"), const(64)]),
            op(2, "BOOL_OR", out="or_out", ins=[vn("c1"), vn("c2")]),
            op(3, "BOOL_NEGATE", out="neg_out", ins=[vn("or_out")]),
            op(4, "INT_LESSEQUAL", out="c3", ins=[vn("len"), const(256)]),
            op(5, "BOOL_AND", out="and_out", ins=[vn("neg_out"), vn("c3")]),
        ]
        lim = {(0, 0): True, (1, 0): True, (4, 0): True}
        f = mkfunc(ops=extra)
        r = check_guard_overflow(f, f.ops[0], 0, "and_out", True, 16, 32, lim)
        assert r is not None
        assert r["witness"] <= 256
        assert r["witness"] >= 64


# ---------------------------------------------------------------------------
# 3.3 — Multiple compares in same branch
# ---------------------------------------------------------------------------


class TestMultipleComparesSameBranch:
    def test_two_overflows_picks_larger_gap(self):
        # OR(len<=128, len<=256), cap=64. Both overflow.
        # Second iteration (both compares in len_idx_map) maximizes to 256.
        ctx = _or_fixture(128, 256, 64)
        results = checker.check(ctx)
        assert len(results) == 1
        assert results[0]["z3_status"] == "sat"
        assert results[0]["gap"] >= 192

    def test_one_tight_one_overflow(self):
        # OR(len<=128, len<=256), cap=128.
        # First compare alone is tight (max 128 == cap). Second iteration
        # with both compares in len_idx_map admits 256 via OR.
        ctx = _or_fixture(128, 256, 128)
        results = checker.check(ctx)
        assert len(results) == 1
        assert results[0]["z3_status"] == "sat"
        assert results[0]["gap"] >= 128


# ---------------------------------------------------------------------------
# 3.4 — Bound arithmetic beyond INT_ADD
# ---------------------------------------------------------------------------


class TestBoundArithmetic:
    def test_bound_via_int_mult(self):
        # INT_MULT(x, 128) where x is opaque — variable bound, no constant.
        extra = [
            op(0, "INT_MULT", out="vbound", ins=[vn("x"), const(128)]),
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

    def test_bound_via_int_left_small_const(self):
        # INT_LEFT(x, 7) where x is opaque — variable bound, no constant.
        extra = [
            op(0, "INT_LEFT", out="vbound", ins=[vn("x"), const(7)]),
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

    def test_bound_via_int_sub(self):
        # INT_SUB(256, x) where x is opaque — variable bound, no constant.
        extra = [
            op(0, "INT_SUB", out="vbound", ins=[const(256), vn("x")]),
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


# ---------------------------------------------------------------------------
# 3.5 — Signed exact-fit
# ---------------------------------------------------------------------------


class TestSignedExactFit:
    def test_signed_le_at_capacity_wraps(self):
        # INT_SLESSEQUAL(len, 64), cap=64.  Signed max is 64, BUT negative
        # values also pass and are huge unsigned → overflow.
        r = _check("INT_SLESSEQUAL", [vn("len"), const(64)], 0, True, 64)
        assert r is not None
        assert r["signed"] is True
        assert r["witness"] > 64

    def test_signed_lt_at_cap_plus_one_wraps(self):
        # INT_SLESS(len, 65), cap=64.  Same signed-wrap behavior.
        r = _check("INT_SLESS", [vn("len"), const(65)], 0, True, 64)
        assert r is not None
        assert r["signed"] is True
        assert r["witness"] > 64

    def test_unsigned_le_at_capacity_tight(self):
        # INT_LESSEQUAL(len, 64), cap=64.  Unsigned max 64 == cap → no overflow.
        r = _check("INT_LESSEQUAL", [vn("len"), const(64)], 0, True, 64)
        assert r is None


# ---------------------------------------------------------------------------
# 3.6 — Signed lower-bound guard (8.9a)
# ---------------------------------------------------------------------------


class TestSignedLowerBoundGuard:
    def test_sless_len_on_right_is_lower_bound(self):
        """INT_SLESS(5, len) with len_idx=1 → lower-bound only → no_upper_bound.

        (int)len > 5: negatives excluded, positive range saturated at signed_max.
        """
        r = _check("INT_SLESS", [const(5), vn("len")], 1, True, 1024)
        assert r == "no_upper_bound"

    def test_slessequal_len_on_right_is_lower_bound(self):
        """INT_SLESSEQUAL(5, len) with len_idx=1 → same, lower-bound only."""
        r = _check("INT_SLESSEQUAL", [const(5), vn("len")], 1, True, 1024)
        assert r == "no_upper_bound"
