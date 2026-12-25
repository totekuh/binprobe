"""Tests for SliceTooLarge sentinel propagation (bug 8.3d).

When backward_slice raises SliceTooLarge, make_slice_cache (helpers.py) and
the detector's sliced() must return None — not empty set — so callers can
distinguish "empty slice" from "unknown".  Checkers must suppress or skip
when they encounter None instead of issuing false positives.
"""

from unittest.mock import patch

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.allocs import find_allocations
from binprobe.pcode.analysis.capacity import recover_capacity
from binprobe.pcode.analysis.dataflow import SliceTooLarge, backward_slice
from binprobe.pcode.analysis.sinks import find_sinks
from binprobe.pcode.checkers import CheckContext
from binprobe.pcode.checkers.guard_capacity_mismatch import (
    GuardCapacityMismatchChecker,
)
from binprobe.pcode.checkers.unguarded import UnguardedCopyChecker
from binprobe.pcode.ir.cfg import Dominators
from binprobe.pcode.ir.model import input_vn as _iv
from binprobe.pcode.solving.helpers import make_slice_cache
from binprobe.pcode.solving.solver import compare_ops

# -- helpers -----------------------------------------------------------


def _build_guarded_func():
    """A function with malloc(64), if (n <= 64) memcpy(ptr, src, n).

    Block 0 (entry): malloc, compare, cbranch
    Block 1 (true edge): memcpy
    Block 2 (false edge): empty
    """
    return mkfunc(
        ops=[
            op(0, "CALL", out="vp", addr="1000"),
            op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), const(64)], addr="1008"),
            op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
            op(3, "CALL", addr="1010"),
        ],
        blocks=[
            blk(0, [], [2, 1], [0, 1, 2]),
            blk(1, [0], [], [3]),
            blk(2, [0], [], []),
        ],
        calls=_calls(
            [
                (0, "malloc", [const(64)]),
                (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
            ]
        ),
    )


def _build_ctx(func, sliced_fn=None):
    """Build a CheckContext for the guarded function fixture."""
    sinks = find_sinks(func)
    assert sinks
    sink = sinks[0]
    allocs = find_allocations(func)
    capacity, cap_source, cap_conf, cap_detail = recover_capacity(func, sink, allocs=allocs)
    assert capacity is not None

    dom = Dominators(func)
    cmp_list = compare_ops(func)

    if sliced_fn is None:
        cache: dict = {}

        def sliced_fn(start):
            key = start if isinstance(start, str) else tuple(start)
            cached = cache.get(key)
            if cached is None:
                cached, _ = backward_slice(func, start)
                cache[key] = cached
            return cached

    len_vns = sliced_fn(sink.length_vn)
    # For the None-slice tests, len_vns comes from a real slice.
    # We only make the condition-vn slice return None.
    if len_vns is None:
        len_vns, _ = backward_slice(func, sink.length_vn)

    sink_block = func.block_of_seq.get(sink.seq)

    branches = []
    for fop in func.ops:
        if fop.get("op") != "CBRANCH":
            continue
        cbr_block = func.block_of_seq.get(fop["seq"])
        if cbr_block is None:
            continue
        inputs = fop.get("inputs", [])
        if len(inputs) < 2:
            continue
        cond_vn = _iv(inputs[1])
        if cond_vn is None:
            continue
        succ = func.blocks_by_id.get(cbr_block, {}).get("succ", [])
        if len(succ) != 2:
            continue
        branches.append((cbr_block, succ[0], succ[1], cond_vn))

    return CheckContext(
        func=func,
        sink=sink,
        capacity=capacity,
        cap_source=cap_source,
        cap_conf=cap_conf,
        cap_detail=cap_detail,
        len_vns=len_vns,
        sink_block=sink_block,
        width_bytes=sink.length_size or func.varnode_size(sink.length_vn) or 4,
        branches=branches,
        dom=dom,
        sliced=sliced_fn,
        compare_list=cmp_list,
        alloc_line=0,
        length_multiplier=1,
    )


# -- 1. Sentinel propagation ------------------------------------------


class TestMakeSliceCacheSentinel:
    def test_returns_none_on_slice_too_large(self):
        """make_slice_cache returns None (not set()) when SliceTooLarge fires."""
        func = _build_guarded_func()
        with patch(
            "binprobe.pcode.solving.helpers.backward_slice",
            side_effect=SliceTooLarge("test"),
        ):
            sliced = make_slice_cache(func)
            result = sliced("vn")
        assert result is None

    def test_caches_none_sentinel(self):
        """A second call with the same key returns None from cache, not re-raises."""
        func = _build_guarded_func()
        call_count = 0

        def _mock_slice(func_, start, **kw):
            nonlocal call_count
            call_count += 1
            raise SliceTooLarge("test")

        with patch("binprobe.pcode.solving.helpers.backward_slice", side_effect=_mock_slice):
            sliced = make_slice_cache(func)
            r1 = sliced("vn")
            r2 = sliced("vn")
        assert r1 is None
        assert r2 is None
        assert call_count == 1  # only called once, second hit from cache

    def test_normal_slice_returns_set(self):
        """Normal (non-raising) backward_slice still returns a proper set."""
        func = _build_guarded_func()
        sliced = make_slice_cache(func)
        result = sliced("vn")
        assert isinstance(result, set)
        assert len(result) > 0  # 'vn' should be in its own slice at minimum


# -- 2. Unguarded checker suppression on None --------------------------


class TestUnguardedSuppression:
    def test_none_slice_suppresses_unguarded(self):
        """When sliced() returns None for a dominating branch, suppress finding."""
        func = _build_guarded_func()

        # Make a sliced that returns None for the condition varnode
        def sliced_with_none(start):
            key = start if isinstance(start, str) else tuple(start)
            # Return real slice for the length varnode, None for everything else
            if key == ("vn",) or key == "vn":
                s, _ = backward_slice(func, start)
                return s
            return None

        ctx = _build_ctx(func, sliced_fn=sliced_with_none)
        checker = UnguardedCopyChecker()
        results = checker.check(ctx)
        # Should suppress: can't prove there's no guard
        assert results == []

    def test_normal_guarded_still_suppressed(self):
        """A properly guarded sink still returns empty (no false positive)."""
        func = _build_guarded_func()
        ctx = _build_ctx(func)
        ctx.solver_found_upper_bound = True
        checker = UnguardedCopyChecker()
        results = checker.check(ctx)
        assert results == []

    def test_unguarded_still_fires_without_branches(self):
        """With no branches at all, unguarded checker still fires normally."""
        func = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            blocks=[blk(0, [], [], [0, 1])],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        ctx = _build_ctx(func)
        checker = UnguardedCopyChecker()
        results = checker.check(ctx)
        assert len(results) == 1
        assert results[0]["guard_type"] == "none"


# -- 3. Guard-mismatch skip on None -----------------------------------


class TestGuardMismatchSkip:
    def test_none_slice_skips_guard(self):
        """Guard-mismatch checker skips branch when sliced returns None."""
        func = _build_guarded_func()

        def sliced_with_none(start):
            key = start if isinstance(start, str) else tuple(start)
            if key == ("vn",) or key == "vn":
                s, _ = backward_slice(func, start)
                return s
            return None

        ctx = _build_ctx(func, sliced_fn=sliced_with_none)
        checker = GuardCapacityMismatchChecker()
        results = checker.check(ctx)
        # Should skip: can't analyse the guard
        assert results == []

    def test_normal_guard_still_works(self):
        """Guard-mismatch checker still works with normal slices."""
        func = _build_guarded_func()
        ctx = _build_ctx(func)
        checker = GuardCapacityMismatchChecker()
        # With a correct guard (n <= 64 and capacity 64), no overflow.
        results = checker.check(ctx)
        assert results == []


# -- 4. Normal function: checkers work correctly -----------------------


class TestNormalFunction:
    def test_unguarded_fires_on_flag_guard(self):
        """A branch on an unrelated flag still lets unguarded fire."""
        func = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_NOTEQUAL", out="vc", ins=[vn("vflag"), const(0)], addr="1004"),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="1008"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),
                blk(2, [0], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        ctx = _build_ctx(func)
        checker = UnguardedCopyChecker()
        results = checker.check(ctx)
        assert len(results) == 1
        assert results[0]["guard_type"] == "none"

    def test_make_slice_cache_empty_vs_none(self):
        """An empty slice (no defs) is distinct from None (too large)."""
        func = _build_guarded_func()
        sliced = make_slice_cache(func)
        # A varnode with no def chain returns a small set (just itself)
        result = sliced("vn")
        assert isinstance(result, set)
        # Confirm it's not None
        assert result is not None
