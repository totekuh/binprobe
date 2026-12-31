"""Tests for finding tier and confidence classification.

Tiering is driven by the 2D matrix ``detection_confidence`` ×
``capacity_confidence`` plus override flags (LUT, JNI, unsigned-wrap).
``guard_type`` no longer influences the tier: every real candidate carries an
explicit ``detection_confidence`` (``Candidate`` defaults it to ``high``), and
an *unset* detection confidence defaults to ``medium`` rather than being
inferred to ``high`` from the guard type.
"""

from binprobe.pcode.analysis.finding_tier import (
    classify_confidence,
    classify_tier,
    enrich_confidence,
    enrich_tiers,
)


class TestConfirmedBounded:
    def test_det_high_cap_high(self):
        c = {"detection_confidence": "high", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_det_high_cap_medium(self):
        c = {"detection_confidence": "high", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_det_high_not_estimated(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "allocation_estimated": False,
        }
        assert classify_tier(c) == "confirmed-bounded"

    def test_det_high_no_jni(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "jni_boundary": False,
        }
        assert classify_tier(c) == "confirmed-bounded"


class TestConfirmedLocal:
    def test_det_medium_cap_high(self):
        c = {"detection_confidence": "medium", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_det_medium_cap_medium(self):
        c = {"detection_confidence": "medium", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-local"

    def test_det_high_cap_low_with_alloc(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "low",
            "alloc_size": 128,
        }
        assert classify_tier(c) == "confirmed-local"

    def test_unguarded_cap_low_large_alloc_demoted(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "low",
            "guard_type": "none",
            "alloc_size": 128,
        }
        assert classify_tier(c) == "confirmed-local"

    def test_unguarded_cap_low_tiny_alloc_stays_bounded(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "low",
            "guard_type": "none",
            "alloc_size": 2,
        }
        assert classify_tier(c) == "confirmed-bounded"


class TestSuspected:
    def test_det_high_cap_low_no_alloc(self):
        c = {"detection_confidence": "high", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"

    def test_det_medium_cap_low(self):
        c = {"detection_confidence": "medium", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"

    def test_lut_pattern_forces_suspected(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "lut_pattern": True,
        }
        assert classify_tier(c) == "suspected"

    def test_capacity_suspect_ratio_forces_suspected(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "capacity_suspect_ratio": True,
        }
        assert classify_tier(c) == "suspected"


class TestNeedsContext:
    def test_jni_boundary_overrides_confirmed_bounded(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "jni_boundary": True,
        }
        assert classify_tier(c) == "needs-context"

    def test_jni_boundary_overrides_low_cap(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "low",
            "allocation_estimated": True,
            "jni_boundary": True,
        }
        assert classify_tier(c) == "needs-context"


class TestUnsignedWrapArtifact:
    """Candidates tagged unsigned_wrap_artifact always get tier 'suspected'."""

    def test_wrap_artifact_overrides_confirmed_bounded(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "unsigned_wrap_artifact": True,
        }
        assert classify_tier(c) == "suspected"

    def test_wrap_artifact_overrides_confirmed_local(self):
        c = {
            "detection_confidence": "medium",
            "capacity_confidence": "medium",
            "unsigned_wrap_artifact": True,
        }
        assert classify_tier(c) == "suspected"

    def test_wrap_artifact_false_does_not_affect_tier(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "unsigned_wrap_artifact": False,
        }
        assert classify_tier(c) == "confirmed-bounded"

    def test_jni_boundary_takes_priority_over_wrap(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "unsigned_wrap_artifact": True,
            "jni_boundary": True,
        }
        assert classify_tier(c) == "needs-context"


class TestUnsetDetectionConfidence:
    """Fallback when detection_confidence is absent (defensive; real candidates
    always carry one).

    Fix 4b: an unset signal defaults to ``medium`` for low-severity / less
    certain classes (``cmd_injection`` CWE-78, ``int_overflow``, the removed
    ``store_extent``, unknown guards) so they can never be auto-promoted to
    confirmed-bounded/high.  It still infers ``high`` only for guard types that
    are high-confidence by construction (``wrong_bound``/``loop_copy``).
    """

    def test_unset_cmd_injection_not_promoted(self):
        c = {"guard_type": "cmd_injection", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_int_overflow_not_promoted(self):
        c = {"guard_type": "int_overflow", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_store_extent_not_promoted(self):
        # store_extent checker is removed; its label must not infer high.
        c = {"guard_type": "store_extent", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_unknown_guard_not_promoted(self):
        c = {"guard_type": "future_checker", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_none_guard_not_promoted(self):
        c = {"guard_type": "none", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_unset_wrong_bound_still_high(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_unset_loop_copy_still_high(self):
        c = {"guard_type": "loop_copy", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_unset_wrong_bound_low_cap_is_suspected(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"

    def test_explicit_det_overrides_guard_inference(self):
        # Even wrong_bound is demoted when a checker explicitly set medium.
        c = {
            "guard_type": "wrong_bound",
            "detection_confidence": "medium",
            "capacity_confidence": "high",
        }
        assert classify_tier(c) == "confirmed-local"


class TestDefaults:
    def test_missing_detection_confidence_defaults_medium(self):
        # det unset -> medium; cap high -> confirmed-local (not bounded)
        assert classify_tier({"capacity_confidence": "high"}) == "confirmed-local"

    def test_missing_capacity_confidence_defaults_low(self):
        assert classify_tier({"detection_confidence": "high"}) == "suspected"

    def test_empty_dict_defaults_suspected(self):
        assert classify_tier({}) == "suspected"

    def test_enrich_handles_missing_fields(self):
        cands = [{"guard_type": "wrong_bound"}]
        enrich_tiers(cands)
        assert cands[0]["finding_tier"] == "suspected"


class TestEnrichTiers:
    def test_adds_tier_to_all(self):
        cands = [
            {"detection_confidence": "high", "capacity_confidence": "high"},
            {"detection_confidence": "medium", "capacity_confidence": "low"},
            {"detection_confidence": "high", "capacity_confidence": "medium"},
        ]
        enrich_tiers(cands)
        assert cands[0]["finding_tier"] == "confirmed-bounded"
        assert cands[1]["finding_tier"] == "suspected"
        assert cands[2]["finding_tier"] == "confirmed-bounded"

    def test_empty_list(self):
        enrich_tiers([])

    def test_idempotent(self):
        cands = [{"detection_confidence": "high", "capacity_confidence": "high"}]
        enrich_tiers(cands)
        tier1 = cands[0]["finding_tier"]
        enrich_tiers(cands)
        assert cands[0]["finding_tier"] == tier1

    def test_sets_finding_tier_on_every_candidate(self):
        cands = [
            {"detection_confidence": "high", "capacity_confidence": "high"},
            {"detection_confidence": "high", "capacity_confidence": "medium"},
            {"detection_confidence": "medium", "capacity_confidence": "low"},
            {"detection_confidence": "high", "capacity_confidence": "high"},
        ]
        enrich_tiers(cands)
        for c in cands:
            assert "finding_tier" in c

    def test_overwrites_existing_tier(self):
        cands = [
            {
                "detection_confidence": "high",
                "capacity_confidence": "high",
                "finding_tier": "wrong_value",
            }
        ]
        enrich_tiers(cands)
        assert cands[0]["finding_tier"] == "confirmed-bounded"


# ---------------------------------------------------------------------------
# classify_confidence / enrich_confidence
# ---------------------------------------------------------------------------


class TestClassifyConfidenceFromTier:
    """Each finding_tier maps to the expected confidence level."""

    def test_confirmed_bounded_is_high(self):
        assert classify_confidence({"finding_tier": "confirmed-bounded"}) == "high"

    def test_confirmed_local_is_medium(self):
        assert classify_confidence({"finding_tier": "confirmed-local"}) == "medium"

    def test_suspected_is_low(self):
        assert classify_confidence({"finding_tier": "suspected"}) == "low"

    def test_needs_context_is_low(self):
        assert classify_confidence({"finding_tier": "needs-context"}) == "low"

    def test_unknown_tier_defaults_low(self):
        assert classify_confidence({"finding_tier": "some-future-tier"}) == "low"


class TestClassifyConfidenceEndToEnd:
    """Tier + confidence combinations produce expected confidence."""

    def test_det_high_cap_high(self):
        c = {"detection_confidence": "high", "capacity_confidence": "high"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "high"

    def test_det_high_cap_medium(self):
        c = {"detection_confidence": "high", "capacity_confidence": "medium"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "high"

    def test_det_medium_cap_high(self):
        c = {"detection_confidence": "medium", "capacity_confidence": "high"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "medium"

    def test_low_cap_is_low(self):
        c = {"detection_confidence": "high", "capacity_confidence": "low"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "low"

    def test_jni_boundary_is_low(self):
        c = {
            "detection_confidence": "high",
            "capacity_confidence": "high",
            "jni_boundary": True,
        }
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "low"


class TestClassifyConfidenceDefaults:
    """No tier = low. No fallback to capacity_confidence."""

    def test_no_tier_is_low(self):
        assert classify_confidence({}) == "low"

    def test_no_tier_ignores_capacity_confidence(self):
        assert classify_confidence({"capacity_confidence": "high"}) == "low"

    def test_tier_none_is_low(self):
        c = {"finding_tier": None, "capacity_confidence": "medium"}
        assert classify_confidence(c) == "low"


class TestEnrichConfidence:
    def test_adds_confidence_to_all(self):
        cands = [
            {"finding_tier": "confirmed-bounded"},
            {"finding_tier": "confirmed-local"},
            {"finding_tier": "suspected"},
            {"finding_tier": "needs-context"},
        ]
        enrich_confidence(cands)
        assert cands[0]["confidence"] == "high"
        assert cands[1]["confidence"] == "medium"
        assert cands[2]["confidence"] == "low"
        assert cands[3]["confidence"] == "low"

    def test_empty_list(self):
        enrich_confidence([])

    def test_idempotent(self):
        cands = [{"finding_tier": "confirmed-bounded"}]
        enrich_confidence(cands)
        assert cands[0]["confidence"] == "high"
        enrich_confidence(cands)
        assert cands[0]["confidence"] == "high"

    def test_overwrites_existing_confidence(self):
        cands = [{"finding_tier": "confirmed-bounded", "confidence": "low"}]
        enrich_confidence(cands)
        assert cands[0]["confidence"] == "high"

    def test_full_pipeline_enrich_tiers_then_confidence(self):
        """Simulate the real enrichment order: tiers first, then confidence."""
        cands = [
            {"detection_confidence": "high", "capacity_confidence": "high"},
            {"detection_confidence": "medium", "capacity_confidence": "low"},
            {"detection_confidence": "high", "capacity_confidence": "medium"},
            {"detection_confidence": "medium", "capacity_confidence": "medium"},
        ]
        enrich_tiers(cands)
        enrich_confidence(cands)
        assert cands[0]["confidence"] == "high"
        assert cands[1]["confidence"] == "low"
        assert cands[2]["confidence"] == "high"
        assert cands[3]["confidence"] == "medium"
