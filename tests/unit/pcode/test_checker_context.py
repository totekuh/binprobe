"""Unit tests for CheckContext.require_sink_fields validation."""

import pytest
from _pcode_builders import mkfunc, op

from binprobe.pcode.checkers import CheckContext
from binprobe.pcode.checkers.guard_capacity_mismatch import GuardCapacityMismatchChecker
from binprobe.pcode.checkers.unguarded import UnguardedCopyChecker


def _minimal_func():
    return mkfunc(ops=[op(0, "COPY", out="v1")])


class _FakeDom:
    def dominates(self, a, b):
        return False


class TestRequireSinkFields:
    def test_all_set_returns_tuple(self):
        ctx = CheckContext(func=_minimal_func())
        ctx.dom = _FakeDom()
        ctx.sliced = lambda vn: set()
        ctx.capacity = 64
        ctx.len_vns = {"v1"}
        ctx.width_bytes = 4
        dom, sliced, cap, lvns, wb = ctx.require_sink_fields()
        assert dom is ctx.dom
        assert sliced is ctx.sliced
        assert cap == 64
        assert lvns == {"v1"}
        assert wb == 4

    def test_missing_dom_raises(self):
        ctx = CheckContext(func=_minimal_func())
        ctx.sliced = lambda vn: set()
        ctx.capacity = 64
        ctx.len_vns = {"v1"}
        ctx.width_bytes = 4
        with pytest.raises(ValueError, match="missing required context"):
            ctx.require_sink_fields()

    def test_missing_sliced_raises(self):
        ctx = CheckContext(func=_minimal_func())
        ctx.dom = _FakeDom()
        ctx.capacity = 64
        ctx.len_vns = {"v1"}
        ctx.width_bytes = 4
        with pytest.raises(ValueError, match="missing required context"):
            ctx.require_sink_fields()

    def test_missing_capacity_raises(self):
        ctx = CheckContext(func=_minimal_func())
        ctx.dom = _FakeDom()
        ctx.sliced = lambda vn: set()
        ctx.len_vns = {"v1"}
        ctx.width_bytes = 4
        with pytest.raises(ValueError, match="missing required context"):
            ctx.require_sink_fields()

    def test_missing_len_vns_raises(self):
        ctx = CheckContext(func=_minimal_func())
        ctx.dom = _FakeDom()
        ctx.sliced = lambda vn: set()
        ctx.capacity = 64
        ctx.width_bytes = 4
        with pytest.raises(ValueError, match="missing required context"):
            ctx.require_sink_fields()

    def test_missing_width_bytes_raises(self):
        ctx = CheckContext(func=_minimal_func())
        ctx.dom = _FakeDom()
        ctx.sliced = lambda vn: set()
        ctx.capacity = 64
        ctx.len_vns = {"v1"}
        with pytest.raises(ValueError, match="missing required context"):
            ctx.require_sink_fields()


class TestCheckerGuards:
    def test_unguarded_checker_raises_without_context(self):
        ctx = CheckContext(func=_minimal_func())
        with pytest.raises(ValueError, match="missing required context"):
            UnguardedCopyChecker().check(ctx)

    def test_guard_mismatch_checker_raises_without_context(self):
        ctx = CheckContext(func=_minimal_func())
        with pytest.raises(ValueError, match="missing required context"):
            GuardCapacityMismatchChecker().check(ctx)
