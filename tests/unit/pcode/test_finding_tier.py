"""Tests for finding tier classification."""

from binprobe.pcode.analysis.finding_tier import classify_tier, enrich_tiers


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
