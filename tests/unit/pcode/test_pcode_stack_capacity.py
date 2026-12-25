"""Unit tests for stack capacity helpers."""

from _pcode_builders import mkfunc

from binprobe.pcode.analysis.capacity import _stack_capacity
from binprobe.pcode.analysis.stack_capacity import _contiguous_extent


class TestStackCapacity:
    def test_array_elem_size_times_count(self):
        f = mkfunc(locals=[{"size": 4, "array": {"elem_size": 4, "count": 32}}])
        assert _stack_capacity(f) == 128

    def test_picks_largest_local(self):
        f = mkfunc(locals=[{"size": 64}, {"size": 256}])
        assert _stack_capacity(f) == 256

    def test_partial_array_uses_plain_size(self):
        f = mkfunc(locals=[{"size": 16, "array": {"elem_size": 4}}])
        assert _stack_capacity(f) == 16

    def test_zero_size_skipped(self):
        f = mkfunc(locals=[{"size": 0}, {"size": 32}])
        assert _stack_capacity(f) == 32

    def test_none_size_skipped(self):
        f = mkfunc(locals=[{"size": None}])
        assert _stack_capacity(f) is None

    def test_empty_locals_returns_none(self):
        f = mkfunc(locals=[])
        assert _stack_capacity(f) is None


class TestContiguousExtent:
    def _loc(self, offset, size, name=None):
        return {
            "name": name or f"local_{abs(offset):x}",
            "size": size,
            "storage": {"stack_offset": offset, "kind": "stack"},
        }

    def test_three_contiguous_merged(self):
        """3 × 2B locals at offsets 100, 102, 104 -> 6B merged."""
        f = mkfunc(locals=[self._loc(-100, 2), self._loc(-102, 2), self._loc(-104, 2)])
        assert _contiguous_extent(f, 100) == 6

    def test_gap_breaks_merge(self):
        """Locals at 100(2B), 104(2B) with gap at 102 -> only 2B."""
        f = mkfunc(locals=[self._loc(-100, 2), self._loc(-104, 2)])
        assert _contiguous_extent(f, 100) == 2

    def test_large_local_returns_none(self):
        """Single large local (>8B) is not a fragment -> None."""
        f = mkfunc(locals=[self._loc(-100, 64)])
        assert _contiguous_extent(f, 100) is None

    def test_single_small_local_returns_size(self):
        """Single small local (<=8B) returns its size."""
        f = mkfunc(locals=[self._loc(-100, 4)])
        assert _contiguous_extent(f, 100) == 4

    def test_unmatched_offset_returns_none(self):
        """No local at requested offset -> None."""
        f = mkfunc(locals=[self._loc(-200, 8)])
        assert _contiguous_extent(f, 100) is None

    def test_gap_not_merged(self):
        """1-byte gap between locals -> not merged (prevents false inflation)."""
        f = mkfunc(locals=[self._loc(-100, 2), self._loc(-103, 2)])
        assert _contiguous_extent(f, 100) == 2
