"""Unit tests for _dedup_sort: deduplication and sort order."""

from binprobe.pcode.detector import _dedup_sort


class TestDedupSort:
    @staticmethod
    def _cand(
        func="f", alloc=64, guard_const=128, guard_type="wrong_bound", confidence="high", gap=64
    ):
        return {
            "file": "test.pcode.json",
            "func_addr_hex": "1000",
            "function": func,
            "alloc_size": alloc,
            "guard_const": guard_const,
            "guard_type": guard_type,
            "capacity_confidence": confidence,
            "gap": gap,
        }

    def test_identical_candidates_deduped(self):
        c = self._cand()
        assert len(_dedup_sort([c, c.copy()])) == 1

    def test_different_guard_const_kept(self):
        a = self._cand(guard_const=128)
        b = self._cand(guard_const=256)
        assert len(_dedup_sort([a, b])) == 2

    def test_different_guard_type_kept(self):
        a = self._cand(guard_type="wrong_bound")
        b = self._cand(guard_type="none", guard_const=None, gap=None)
        assert len(_dedup_sort([a, b])) == 2

    def test_sort_high_confidence_first(self):
        low = self._cand(func="low", confidence="low", gap=100)
        high = self._cand(func="high", confidence="high", gap=50)
        result = _dedup_sort([low, high])
        assert result[0]["function"] == "high"
        assert result[1]["function"] == "low"

    def test_sort_larger_gap_first(self):
        small = self._cand(func="small", gap=50)
        big = self._cand(func="big", gap=100)
        result = _dedup_sort([small, big])
        assert result[0]["function"] == "big"
        assert result[1]["function"] == "small"

    def test_unguarded_gap_none_sorts_before_numeric_gap(self):
        guarded = self._cand(func="guarded", gap=50)
        unguarded = self._cand(func="unguarded", gap=None, guard_type="none", guard_const=None)
        result = _dedup_sort([guarded, unguarded])
        assert result[0]["function"] == "unguarded"

    def test_empty_input(self):
        assert _dedup_sort([]) == []

    def test_different_sink_addr_kept(self):
        a = self._cand()
        a["sink_addr"] = 0x1000
        b = self._cand()
        b["sink_addr"] = 0x2000
        assert len(_dedup_sort([a, b])) == 2

    def test_same_sink_addr_deduped(self):
        a = self._cand()
        a["sink_addr"] = 0x1000
        b = self._cand()
        b["sink_addr"] = 0x1000
        assert len(_dedup_sort([a, b])) == 1

    def test_irrelevant_field_still_deduped(self):
        a = self._cand()
        a["alloc_call"] = "malloc"
        b = self._cand()
        b["alloc_call"] = "kmalloc"
        assert len(_dedup_sort([a, b])) == 1
