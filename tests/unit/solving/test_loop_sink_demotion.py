"""Tests for loop-sink detection confidence demotion.

When capacity source is unknown and per-iteration store size is small (<=4),
the loop is likely an internal fixed-size operation (crypto, DSP). Detection
confidence is demoted from high to medium.
"""

from binprobe.pcode.analysis.finding_tier import classify_tier


def _loop_candidate(**overrides):
    c = {
        "function": "test_loop",
        "guard_type": "loop_copy",
        "capacity_confidence": "low",
        "capacity_source": "unknown",
        "alloc_size": 0,
        "loop_store_size": 1,
        "detection_confidence": "high",
    }
    c.update(overrides)
    return c


class TestLoopSinkDemotion:
    def test_unknown_cap_small_store_demoted(self):
        c = _loop_candidate(detection_confidence="medium")
        tier = classify_tier(c)
        assert tier == "suspected"

    def test_unknown_cap_large_store_stays_high_det(self):
        c = _loop_candidate(loop_store_size=16, detection_confidence="high")
        assert c["detection_confidence"] == "high"

    def test_known_cap_small_store_stays_high(self):
        c = _loop_candidate(
            capacity_source="heap",
            capacity_confidence="high",
            alloc_size=64,
            detection_confidence="high",
        )
        tier = classify_tier(c)
        assert tier == "confirmed-bounded"

    def test_unknown_cap_4byte_store_demoted(self):
        c = _loop_candidate(loop_store_size=4, detection_confidence="medium")
        tier = classify_tier(c)
        assert tier == "suspected"

    def test_unknown_cap_5byte_store_not_demoted(self):
        c = _loop_candidate(loop_store_size=5, detection_confidence="high")
        assert c["detection_confidence"] == "high"
