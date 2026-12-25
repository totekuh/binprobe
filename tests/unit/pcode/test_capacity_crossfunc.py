"""Tests for callgraph-validated cross-func capacity matching."""

from binprobe.pcode.analysis.capacity import _alloc_reachable


class TestAllocReachable:
    def test_direct_caller(self):
        cg = {"func_b": ["func_a"]}
        assert _alloc_reachable(cg, "func_b", "func_a") is True

    def test_transitive_3_hops(self):
        cg = {
            "func_d": ["func_c"],
            "func_c": ["func_b"],
            "func_b": ["func_a"],
        }
        assert _alloc_reachable(cg, "func_d", "func_a") is True

    def test_unreachable(self):
        cg = {
            "func_b": ["func_a"],
            "func_d": ["func_c"],
        }
        assert _alloc_reachable(cg, "func_b", "func_c") is False

    def test_max_hops_exceeded(self):
        cg = {
            "f5": ["f4"],
            "f4": ["f3"],
            "f3": ["f2"],
            "f2": ["f1"],
            "f1": ["f0"],
            "f0": ["alloc"],
        }
        assert _alloc_reachable(cg, "f5", "alloc", max_hops=3) is False
        assert _alloc_reachable(cg, "f5", "alloc", max_hops=6) is True

    def test_empty_callgraph(self):
        assert _alloc_reachable({}, "func_a", "func_b") is False

    def test_self_reachable_via_caller(self):
        cg = {"func_a": ["func_a"]}
        assert _alloc_reachable(cg, "func_a", "func_a") is True

    def test_cycle_does_not_hang(self):
        cg = {
            "func_a": ["func_b"],
            "func_b": ["func_a"],
        }
        assert _alloc_reachable(cg, "func_a", "unrelated") is False
