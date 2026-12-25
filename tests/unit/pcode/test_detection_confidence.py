"""Tests for the 2D confidence matrix: detection_confidence × capacity_confidence."""

from binprobe.pcode.analysis.finding_tier import classify_confidence, classify_tier


class TestDetectionConfidenceMatrix:
    """The 2D matrix: det=high promotes cap=medium to confirmed-bounded."""

    def test_det_high_cap_high_bounded(self):
        c = {"detection_confidence": "high", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_det_high_cap_medium_bounded(self):
        c = {"detection_confidence": "high", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_det_high_cap_low_with_alloc_local(self):
        c = {"detection_confidence": "high", "capacity_confidence": "low", "alloc_size": 549}
        assert classify_tier(c) == "confirmed-local"

    def test_det_high_cap_low_no_alloc_suspected(self):
        c = {"detection_confidence": "high", "capacity_confidence": "low", "alloc_size": 0}
        assert classify_tier(c) == "suspected"

    def test_det_medium_cap_high_local(self):
        c = {"detection_confidence": "medium", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_det_medium_cap_medium_local(self):
        c = {"detection_confidence": "medium", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-local"

    def test_det_medium_cap_low_suspected(self):
        c = {"detection_confidence": "medium", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"


class TestUnsetDetectionConfidence:
    """Fallback when detection_confidence is absent (Fix 4b).

    Low-severity / less-certain classes (cmd_injection CWE-78, int_overflow,
    the removed store_extent, unknown guards) must NOT be auto-promoted to
    confirmed-bounded/high on a missing signal.  Guard types that are
    high-confidence by construction (wrong_bound/loop_copy) still infer high.
    """

    def test_unset_cmd_injection_not_promoted(self):
        # CWE-78 / SARIF note: must never auto-promote to bounded.
        c = {"guard_type": "cmd_injection", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_int_overflow_not_promoted(self):
        c = {"guard_type": "int_overflow", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_store_extent_not_promoted(self):
        c = {"guard_type": "store_extent", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_none_guard_not_promoted(self):
        c = {"guard_type": "none", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_wrong_bound_still_high(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_unset_loop_copy_still_high(self):
        c = {"guard_type": "loop_copy", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_unset_low_cap_is_suspected(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"

    def test_explicit_det_overrides_guard_inference(self):
        c = {
            "guard_type": "wrong_bound",
            "detection_confidence": "medium",
            "capacity_confidence": "high",
        }
        assert classify_tier(c) == "confirmed-local"


class TestLoopCopyTiers:
    """Loop-copy candidates set detection_confidence='high' explicitly."""

    def test_loop_copy_high_cap_bounded(self):
        c = {"detection_confidence": "high", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_loop_copy_medium_cap_bounded(self):
        c = {"detection_confidence": "high", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_loop_copy_low_cap_with_alloc_local(self):
        c = {"detection_confidence": "high", "capacity_confidence": "low", "alloc_size": 549}
        assert classify_tier(c) == "confirmed-local"

    def test_loop_copy_low_cap_no_alloc_suspected(self):
        c = {"detection_confidence": "high", "capacity_confidence": "low", "alloc_size": 0}
        assert classify_tier(c) == "suspected"

    def test_loop_copy_high_cap_end_to_end(self):
        c = {"detection_confidence": "high", "capacity_confidence": "high"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "high"

    def test_loop_copy_medium_cap_end_to_end(self):
        c = {"detection_confidence": "high", "capacity_confidence": "medium"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "high"

    def test_loop_copy_low_cap_alloc_end_to_end(self):
        c = {"detection_confidence": "high", "capacity_confidence": "low", "alloc_size": 549}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "medium"
