"""Tests for gap:capacity ratio demotion in guard-capacity-mismatch.

When the gap-to-capacity ratio exceeds 256, the capacity recovery likely
linked the wrong allocation. The finding is tagged and demoted to suspected.
"""

from binprobe.pcode.analysis.finding_tier import classify_tier
from binprobe.pcode.checkers.guard_capacity_mismatch import _GAP_RATIO_THRESHOLD


def _base_candidate(**overrides):
    c = {
        "function": "test_func",
        "alloc_size": 64,
        "guard_const": 128,
        "width_bits": 32,
        "signed": False,
        "inclusive": True,
        "z3_status": "sat",
        "z3_witness": 128,
        "guard_type": "wrong_bound",
        "capacity_confidence": "high",
    }
    c.update(overrides)
    return c


class TestRatioThreshold:
    def test_threshold_is_256(self):
        assert _GAP_RATIO_THRESHOLD == 256


class TestRatioDemotion:
    def test_extreme_ratio_demoted(self):
        c = _base_candidate(
            alloc_size=2,
            gap=62993,
            capacity_suspect_ratio=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"

    def test_moderate_ratio_not_demoted(self):
        c = _base_candidate(alloc_size=26, gap=2278)
        assert 2278 // 26 < _GAP_RATIO_THRESHOLD
        assert classify_tier(c) == "confirmed-bounded"

    def test_small_ratio_not_demoted(self):
        c = _base_candidate(alloc_size=64, gap=64)
        assert classify_tier(c) == "confirmed-bounded"

    def test_wrap_artifact_not_double_tagged(self):
        c = _base_candidate(
            alloc_size=2,
            gap=0x50000000,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"
        assert c.get("capacity_suspect_ratio") is None

    def test_just_above_threshold(self):
        c = _base_candidate(
            alloc_size=100,
            gap=25700,
            capacity_suspect_ratio=True,
            capacity_confidence="low",
        )
        assert 25700 // 100 == 257
        assert classify_tier(c) == "suspected"

    def test_just_at_threshold_not_tagged(self):
        c = _base_candidate(alloc_size=100, gap=25600)
        assert 25600 // 100 == 256
        assert classify_tier(c) == "confirmed-bounded"


class TestSignedWrapGuardBelowCapacity:
    def test_signed_guard_below_cap_demoted(self):
        c = _base_candidate(
            signed=True,
            guard_const=1,
            alloc_size=1200,
            gap=4294966095,
            capacity_suspect_ratio=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"

    def test_signed_guard_equal_cap_not_demoted(self):
        c = _base_candidate(
            signed=True,
            guard_const=128,
            alloc_size=128,
            gap=4294967167,
        )
        assert c.get("capacity_suspect_ratio") is None
        assert classify_tier(c) == "confirmed-bounded"

    def test_signed_guard_above_cap_not_demoted(self):
        c = _base_candidate(
            signed=True,
            guard_const=4097,
            alloc_size=4096,
            gap=4294963199,
        )
        assert c.get("capacity_suspect_ratio") is None
        assert classify_tier(c) == "confirmed-bounded"

    def test_signed_small_gap_not_demoted(self):
        c = _base_candidate(
            signed=True,
            guard_const=16,
            alloc_size=537,
            gap=200,
        )
        assert classify_tier(c) == "confirmed-bounded"
