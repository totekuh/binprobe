"""Tests for finding tier and confidence classification."""

from binprobe.pcode.analysis.finding_tier import (
    classify_confidence,
    classify_tier,
    enrich_confidence,
    enrich_tiers,
)


class TestConfirmedBounded:
    def test_wrong_bound_high(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_store_extent_high(self):
        c = {"guard_type": "store_extent", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-bounded"

    def test_wrong_bound_high_not_estimated(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "allocation_estimated": False,
        }
        assert classify_tier(c) == "confirmed-bounded"

    def test_wrong_bound_high_no_jni(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "jni_boundary": False,
        }
        assert classify_tier(c) == "confirmed-bounded"


class TestConfirmedLocal:
    def test_wrong_bound_medium(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-local"

    def test_unguarded_high(self):
        c = {"guard_type": "none", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_int_overflow_high(self):
        c = {"guard_type": "int_overflow", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"

    def test_int_overflow_medium(self):
        c = {"guard_type": "int_overflow", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-local"

    def test_store_extent_medium(self):
        c = {"guard_type": "store_extent", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-local"

    def test_none_guard_medium(self):
        c = {"guard_type": "none", "capacity_confidence": "medium"}
        assert classify_tier(c) == "confirmed-local"


class TestSuspected:
    def test_low_conf_wrong_bound(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"

    def test_estimated_overrides_high(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "allocation_estimated": True,
        }
        assert classify_tier(c) == "suspected"

    def test_estimated_overrides_medium(self):
        c = {
            "guard_type": "store_extent",
            "capacity_confidence": "medium",
            "allocation_estimated": True,
        }
        assert classify_tier(c) == "suspected"

    def test_int_overflow_low_via_early_return(self):
        c = {"guard_type": "int_overflow", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"

    def test_int_overflow_estimated_hits_early_return(self):
        c = {
            "guard_type": "int_overflow",
            "capacity_confidence": "high",
            "allocation_estimated": True,
        }
        assert classify_tier(c) == "suspected"

    def test_unguarded_low(self):
        c = {"guard_type": "none", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"

    def test_unknown_guard_type_low(self):
        c = {"guard_type": "something_new", "capacity_confidence": "low"}
        assert classify_tier(c) == "suspected"

    def test_unknown_guard_type_high_is_confirmed_local(self):
        c = {"guard_type": "future_checker", "capacity_confidence": "high"}
        assert classify_tier(c) == "confirmed-local"


class TestNeedsContext:
    def test_cmd_injection_high(self):
        c = {"guard_type": "cmd_injection", "capacity_confidence": "high"}
        assert classify_tier(c) == "needs-context"

    def test_cmd_injection_low(self):
        c = {"guard_type": "cmd_injection", "capacity_confidence": "low"}
        assert classify_tier(c) == "needs-context"

    def test_cmd_injection_medium(self):
        c = {"guard_type": "cmd_injection", "capacity_confidence": "medium"}
        assert classify_tier(c) == "needs-context"

    def test_jni_boundary_overrides_confirmed_bounded(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "jni_boundary": True,
        }
        assert classify_tier(c) == "needs-context"

    def test_jni_boundary_overrides_store_extent(self):
        c = {
            "guard_type": "store_extent",
            "capacity_confidence": "high",
            "jni_boundary": True,
        }
        assert classify_tier(c) == "needs-context"

    def test_jni_boundary_overrides_int_overflow(self):
        c = {
            "guard_type": "int_overflow",
            "capacity_confidence": "high",
            "jni_boundary": True,
        }
        assert classify_tier(c) == "needs-context"

    def test_jni_boundary_overrides_estimated(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "low",
            "allocation_estimated": True,
            "jni_boundary": True,
        }
        assert classify_tier(c) == "needs-context"


class TestUnsignedWrapArtifact:
    """Candidates tagged unsigned_wrap_artifact always get tier 'suspected'."""

    def test_wrap_artifact_overrides_confirmed_bounded(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "unsigned_wrap_artifact": True,
        }
        assert classify_tier(c) == "suspected"

    def test_wrap_artifact_overrides_confirmed_local(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "medium",
            "unsigned_wrap_artifact": True,
        }
        assert classify_tier(c) == "suspected"

    def test_wrap_artifact_low_conf_still_suspected(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "low",
            "unsigned_wrap_artifact": True,
        }
        assert classify_tier(c) == "suspected"

    def test_wrap_artifact_false_does_not_affect_tier(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "unsigned_wrap_artifact": False,
        }
        assert classify_tier(c) == "confirmed-bounded"

    def test_jni_boundary_takes_priority_over_wrap(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "unsigned_wrap_artifact": True,
            "jni_boundary": True,
        }
        assert classify_tier(c) == "needs-context"


class TestDefaults:
    def test_missing_guard_type_defaults_suspected(self):
        assert classify_tier({"capacity_confidence": "high"}) == "confirmed-local"

    def test_missing_capacity_confidence_defaults_low(self):
        assert classify_tier({"guard_type": "wrong_bound"}) == "suspected"

    def test_empty_dict_defaults_suspected(self):
        assert classify_tier({}) == "suspected"

    def test_enrich_handles_missing_fields(self):
        cands = [{"guard_type": "wrong_bound"}]
        enrich_tiers(cands)
        assert cands[0]["finding_tier"] == "suspected"


class TestEnrichTiers:
    def test_adds_tier_to_all(self):
        cands = [
            {"guard_type": "wrong_bound", "capacity_confidence": "high"},
            {"guard_type": "none", "capacity_confidence": "low"},
            {"guard_type": "cmd_injection", "capacity_confidence": "medium"},
        ]
        enrich_tiers(cands)
        assert cands[0]["finding_tier"] == "confirmed-bounded"
        assert cands[1]["finding_tier"] == "suspected"
        assert cands[2]["finding_tier"] == "needs-context"

    def test_empty_list(self):
        enrich_tiers([])

    def test_idempotent(self):
        cands = [{"guard_type": "wrong_bound", "capacity_confidence": "high"}]
        enrich_tiers(cands)
        tier1 = cands[0]["finding_tier"]
        enrich_tiers(cands)
        assert cands[0]["finding_tier"] == tier1

    def test_sets_finding_tier_on_every_candidate(self):
        cands = [
            {"guard_type": "wrong_bound", "capacity_confidence": "high"},
            {"guard_type": "int_overflow", "capacity_confidence": "medium"},
            {"guard_type": "none", "capacity_confidence": "low"},
            {"guard_type": "cmd_injection", "capacity_confidence": "high"},
        ]
        enrich_tiers(cands)
        for c in cands:
            assert "finding_tier" in c

    def test_overwrites_existing_tier(self):
        cands = [
            {
                "guard_type": "wrong_bound",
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
        c = {"finding_tier": "confirmed-bounded"}
        assert classify_confidence(c) == "high"

    def test_confirmed_local_is_medium(self):
        c = {"finding_tier": "confirmed-local"}
        assert classify_confidence(c) == "medium"

    def test_suspected_is_low(self):
        c = {"finding_tier": "suspected"}
        assert classify_confidence(c) == "low"

    def test_needs_context_is_low(self):
        c = {"finding_tier": "needs-context"}
        assert classify_confidence(c) == "low"

    def test_unknown_tier_defaults_low(self):
        c = {"finding_tier": "some-future-tier"}
        assert classify_confidence(c) == "low"


class TestClassifyConfidenceEndToEnd:
    """Tier + capacity_confidence combinations produce expected confidence."""

    def test_wrong_bound_high_cap(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "high"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "high"

    def test_store_extent_high_cap(self):
        c = {"guard_type": "store_extent", "capacity_confidence": "high"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "high"

    def test_wrong_bound_medium_cap(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "medium"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "medium"

    def test_unguarded_high_cap(self):
        c = {"guard_type": "none", "capacity_confidence": "high"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "medium"

    def test_int_overflow_medium_cap(self):
        c = {"guard_type": "int_overflow", "capacity_confidence": "medium"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "medium"

    def test_low_cap_any_guard(self):
        c = {"guard_type": "wrong_bound", "capacity_confidence": "low"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "low"

    def test_estimated_overrides_to_low(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "allocation_estimated": True,
        }
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "low"

    def test_cmd_injection_is_low(self):
        c = {"guard_type": "cmd_injection", "capacity_confidence": "high"}
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "low"

    def test_jni_boundary_is_low(self):
        c = {
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "jni_boundary": True,
        }
        c["finding_tier"] = classify_tier(c)
        assert classify_confidence(c) == "low"


class TestClassifyConfidenceDefaults:
    """Missing fields fall back to low, never None or crash."""

    def test_no_tier_no_cap_conf(self):
        assert classify_confidence({}) == "low"

    def test_no_tier_falls_back_to_capacity_confidence(self):
        c = {"capacity_confidence": "high"}
        assert classify_confidence(c) == "high"

    def test_no_tier_medium_cap_conf(self):
        c = {"capacity_confidence": "medium"}
        assert classify_confidence(c) == "medium"

    def test_no_tier_low_cap_conf(self):
        c = {"capacity_confidence": "low"}
        assert classify_confidence(c) == "low"

    def test_tier_none_value_uses_fallback(self):
        c = {"finding_tier": None, "capacity_confidence": "medium"}
        assert classify_confidence(c) == "medium"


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
            {"guard_type": "wrong_bound", "capacity_confidence": "high"},
            {"guard_type": "none", "capacity_confidence": "low"},
            {"guard_type": "cmd_injection", "capacity_confidence": "medium"},
            {"guard_type": "int_overflow", "capacity_confidence": "medium"},
        ]
        enrich_tiers(cands)
        enrich_confidence(cands)
        assert cands[0]["confidence"] == "high"
        assert cands[1]["confidence"] == "low"
        assert cands[2]["confidence"] == "low"
        assert cands[3]["confidence"] == "medium"
