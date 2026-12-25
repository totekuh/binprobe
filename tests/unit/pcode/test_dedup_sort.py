"""Tests for _dedup_sort: duplicate resolution prefers higher confidence."""

import random

from binprobe.pcode.detector import _dedup_sort


def _cand(
    func="f",
    alloc_size=64,
    guard_type="loop_copy",
    cap_conf="low",
    sink="loop_copy",
    func_addr_hex="0x1000",
    sink_addr=0,
):
    return {
        "file": "test.pcode.json",
        "func_addr_hex": func_addr_hex,
        "function": func,
        "alloc_size": alloc_size,
        "guard_const": None,
        "guard_type": guard_type,
        "capacity_confidence": cap_conf,
        "sink": sink,
        "sink_addr": sink_addr,
        "gap": None,
    }


class TestDedupSort:
    def test_higher_confidence_wins(self):
        low = _cand(cap_conf="low")
        high = _cand(cap_conf="high")
        result = _dedup_sort([low, high])
        assert len(result) == 1
        assert result[0]["capacity_confidence"] == "high"

    def test_higher_confidence_wins_reverse_order(self):
        low = _cand(cap_conf="low")
        high = _cand(cap_conf="high")
        result = _dedup_sort([high, low])
        assert len(result) == 1
        assert result[0]["capacity_confidence"] == "high"

    def test_equal_confidence_keeps_first(self):
        a = _cand(cap_conf="medium", sink="s1")
        b = _cand(cap_conf="medium", sink="s2")
        result = _dedup_sort([a, b])
        assert len(result) == 1
        assert result[0]["sink"] == "s1"

    def test_different_keys_not_deduped(self):
        a = _cand(func="f1", cap_conf="low")
        b = _cand(func="f2", cap_conf="low")
        result = _dedup_sort([a, b])
        assert len(result) == 2

    def test_total_order_is_shuffle_invariant(self):
        # Candidates that tie on the primary key (same confidence, all gap=None)
        # but differ on the stable tie-breakers (function, func_addr_hex,
        # sink_addr, sink). The final order must be identical no matter what
        # order they were produced in — this is the invariant CLAUDE.md claims
        # for _dedup_sort (order-independent output for any jobs=N).
        cands = [
            _cand(func="fa", func_addr_hex="0x1000", sink_addr=0x10, sink="memcpy"),
            _cand(func="fa", func_addr_hex="0x1000", sink_addr=0x20, sink="strcpy"),
            _cand(func="fb", func_addr_hex="0x2000", sink_addr=0x10, sink="memcpy"),
            _cand(func="fc", func_addr_hex="0x3000", sink_addr=0x30, sink="sprintf"),
            _cand(func="fd", func_addr_hex="0x4000", sink_addr=0x40, sink="memmove"),
        ]
        baseline = _dedup_sort(list(cands))
        assert len(baseline) == len(cands)
        rng = random.Random(1234)
        for _ in range(20):
            shuffled = list(cands)
            rng.shuffle(shuffled)
            assert _dedup_sort(shuffled) == baseline
