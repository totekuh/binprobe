"""Tests for unsigned-wrap artifact suppression in guard-capacity-mismatch.

When Z3 Optimize.maximize() finds a bitvector value that wraps around due to
signed/unsigned comparison mismatches, the resulting overflow_bytes is near
UINT32_MAX (or UINT64_MAX).  These are not real overflows — no buffer overflow
produces 1+ GB of overwrite.  The checker tags them and the tier classifier
downgrades them.
"""

from binprobe.pcode.analysis.finding_tier import classify_tier
from binprobe.pcode.checkers.guard_capacity_mismatch import (
    _WRAP_ARTIFACT_THRESHOLD,
)
from binprobe.verifier import verify_all


def _base_candidate(**overrides):
    """Minimal candidate dict for verifier/tier tests."""
    c = {
        "function": "test_func",
        "alloc_size": 0x100,
        "guard_const": 0x200,
        "width_bits": 32,
        "signed": True,
        "inclusive": True,
        "z3_status": "sat",
        "z3_witness": 0x200,
        "guard_type": "wrong_bound",
        "capacity_confidence": "high",
    }
    c.update(overrides)
    return c


class TestThresholdConstant:
    def test_threshold_is_1gb(self):
        assert _WRAP_ARTIFACT_THRESHOLD == 0x40000000


class TestWrapArtifactTagging:
    """Positive cases: overflow_bytes above threshold are tagged."""

    def test_field_test_overflow_4294966758(self):
        """D3N_HandleGlobalCallReference: overflow near UINT32_MAX."""
        gap = 4294966758
        witness = 0x100 + gap
        c = _base_candidate(
            z3_witness=witness,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"
        result = verify_all([c])
        entry = result["confirmed"][0]
        assert entry["z3"]["overflow_bytes"] > _WRAP_ARTIFACT_THRESHOLD

    def test_field_test_overflow_near_uint32_max(self):
        """D3N_CF_Req-style: overflow near UINT32_MAX from unsigned wrap."""
        gap = 4294967291
        witness = 0x100 + gap
        c = _base_candidate(
            z3_witness=witness,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"
        result = verify_all([c])
        entry = result["confirmed"][0]
        assert entry["z3"]["overflow_bytes"] > _WRAP_ARTIFACT_THRESHOLD

    def test_field_test_ilbc_decode(self):
        """iLBC_decode: overflow=2147483487 (0x7FFFFF5F), near INT32_MAX."""
        gap = 2147483487
        witness = 0x100 + gap
        c = _base_candidate(
            z3_witness=witness,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"
        assert gap > _WRAP_ARTIFACT_THRESHOLD

    def test_field_test_d3n_cf_req(self):
        """D3N_CF_Req: data_size=1073741824 (0x40000000), 1GB exactly."""
        gap = 0x40000001
        witness = 0x100 + gap
        c = _base_candidate(
            z3_witness=witness,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"
        assert gap > _WRAP_ARTIFACT_THRESHOLD

    def test_boundary_0x40000001(self):
        """Just above threshold is tagged."""
        gap = 0x40000001
        witness = 0x100 + gap
        c = _base_candidate(
            z3_witness=witness,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"


class TestNonWrapNotTagged:
    """Negative cases: real overflows are not tagged."""

    def test_overflow_128_not_tagged(self):
        gap = 128
        witness = 0x100 + gap
        c = _base_candidate(z3_witness=witness)
        assert "unsigned_wrap_artifact" not in c
        assert classify_tier(c) == "confirmed-bounded"

    def test_overflow_65536_not_tagged(self):
        gap = 65536
        witness = 0x100 + gap
        c = _base_candidate(z3_witness=witness)
        assert "unsigned_wrap_artifact" not in c
        assert classify_tier(c) == "confirmed-bounded"

    def test_just_under_threshold(self):
        """0x3FFFFFFF is just below 0x40000000, not tagged."""
        gap = 0x3FFFFFFF
        witness = 0x100 + gap
        c = _base_candidate(z3_witness=witness)
        assert "unsigned_wrap_artifact" not in c
        assert classify_tier(c) == "confirmed-bounded"

    def test_exactly_at_threshold_not_tagged(self):
        """0x40000000 exactly is NOT above threshold (> not >=)."""
        gap = 0x40000000
        witness = 0x100 + gap
        c = _base_candidate(z3_witness=witness)
        assert "unsigned_wrap_artifact" not in c


class TestVerifierPropagation:
    """Wrap-artifact candidates still get verified (z3 sat) but carry the flag."""

    def test_wrap_artifact_still_confirmed_in_verifier(self):
        """The verifier confirms the candidate (z3 sat) even with the flag."""
        c = _base_candidate(
            z3_witness=0x100 + 0xFFFFFE00,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        result = verify_all([c])
        assert result["summary"]["confirmed_overflows"] == 1
        entry = result["confirmed"][0]
        assert entry["unsigned_wrap_artifact"] is True
        assert entry["z3"]["status"] == "sat"

    def test_wrap_artifact_flag_absent_on_normal(self):
        c = _base_candidate(z3_witness=0x200)
        result = verify_all([c])
        assert result["summary"]["confirmed_overflows"] == 1
        assert "unsigned_wrap_artifact" not in result["confirmed"][0]


class TestSignedWrapArtifact:
    """Signed comparisons with huge gaps are also caught by the safety-net."""

    def test_signed_huge_gap_tagged(self):
        """Signed guard with gap > threshold: wrap_artifact safety-net fires."""
        gap = 2147483643  # 0x7FFFFFFB — Fritz!Box iLBC_decode pattern
        c = _base_candidate(
            signed=True,
            z3_witness=0x4 + gap,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"

    def test_signed_full_unsigned_gap_tagged(self):
        """INT_SLESS with gap near UINT32_MAX — D3N_CF_Req pattern."""
        gap = 4294967294  # 0xFFFFFFFE
        c = _base_candidate(
            signed=True,
            z3_witness=0x1 + gap,
            unsigned_wrap_artifact=True,
            capacity_confidence="low",
        )
        assert classify_tier(c) == "suspected"
