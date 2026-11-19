"""Unit tests for the thin Z3 verdict layer."""

from sem_boundcheck.verifier import verify_all, verify_candidate, verify_overflow


class TestVerifyOverflow:
    def test_overflow_possible(self):
        result = verify_overflow(0x800, 0x92A)
        assert result is not None
        assert result["status"] == "sat"
        assert result["overflow_bytes"] > 0
        assert result["data_size"] > 0x800
        assert result["data_size"] <= 0x92A

    def test_no_overflow_when_equal(self):
        assert verify_overflow(0x800, 0x800) is None

    def test_no_overflow_when_guard_smaller(self):
        assert verify_overflow(0x1000, 0x800) is None

    def test_exclusive_compare_excludes_bound(self):
        # With a strict "<" guard, length is capped at guard-1.
        result = verify_overflow(0x800, 0x801, inclusive=False)
        # guard-1 == 0x800 == capacity, so no strictly-greater length passes.
        assert result is None
        result2 = verify_overflow(0x800, 0x802, inclusive=False)
        assert result2 is not None

    def test_signed_guard_allows_negative_wrap(self):
        # A signed guard with a tiny positive bound still admits a negative
        # length, which the unsigned sink reads as a huge copy.
        result = verify_overflow(0x800, 0x10, signed=True)
        assert result is not None
        assert result["overflow_bytes"] > 0


class TestVerifyCandidate:
    def _cand(self, **extra):
        # width_bits/signed/inclusive are always set by the detector and are now
        # required (not defaulted) by verify_candidate.
        c = {
            "function": "f",
            "alloc_size": 0x800,
            "guard_const": 0x92A,
            "width_bits": 32,
            "signed": False,
            "inclusive": True,
        }
        c.update(extra)
        return c

    def test_golden_sat(self):
        result = verify_candidate(self._cand())
        assert result["status"] == "sat"
        assert result["gap"] == 0x92A - 0x800
        assert result["gap"] == 298
        assert result["overflow_bytes"] > 0

    def test_unsat_when_guard_not_above_capacity(self):
        result = verify_candidate(self._cand(alloc_size=0x1000, guard_const=0x800))
        assert result["status"] == "unsat"

    def test_missing_required_key_is_loud(self):
        import pytest

        # A candidate without inclusive/signed/width_bits is a detector bug, not
        # something to silently default.
        with pytest.raises(KeyError):
            verify_candidate(
                {"function": "f", "alloc_size": 0x800, "guard_const": 0x92A}
            )


class TestVerifyAll:
    def test_separates_confirmed_and_unconfirmed(self):
        candidates = [
            {
                "function": "vuln",
                "alloc_size": 0x800,
                "alloc_hex": "0x800",
                "guard_const": 0x92A,
                "guard_hex": "0x92a",
                "gap": 298,
                "width_bits": 32,
                "signed": False,
                "inclusive": True,
            },
            {
                "function": "safe",
                "alloc_size": 0x1000,
                "alloc_hex": "0x1000",
                "guard_const": 0x800,
                "guard_hex": "0x800",
                "gap": -2048,
                "width_bits": 32,
                "signed": False,
                "inclusive": True,
            },
        ]
        results = verify_all(candidates)
        assert results["summary"]["confirmed_overflows"] == 1
        assert results["summary"]["unconfirmed"] == 1
        assert results["confirmed"][0]["function"] == "vuln"
        assert results["unconfirmed"][0]["function"] == "safe"

    def test_empty_candidates(self):
        results = verify_all([])
        assert results["summary"]["total_candidates"] == 0
        assert results["summary"]["confirmed_overflows"] == 0
        assert results["confirmed"] == []
