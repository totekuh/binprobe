"""Unit tests for Confidence enum: rank() and at_least()."""

from binprobe.confidence import Confidence


class TestRank:
    def test_enum_high(self):
        assert Confidence.rank(Confidence.high) == 3

    def test_string_medium(self):
        assert Confidence.rank("medium") == 2

    def test_string_low(self):
        assert Confidence.rank("low") == 1

    def test_invalid_returns_zero(self):
        assert Confidence.rank("bogus") == 0

    def test_empty_returns_zero(self):
        assert Confidence.rank("") == 0


class TestAtLeast:
    def test_filters_below_threshold(self):
        items = [
            {"capacity_confidence": "high"},
            {"capacity_confidence": "medium"},
            {"capacity_confidence": "low"},
        ]
        result = Confidence.at_least(items, "medium")
        assert len(result) == 2
        confs = {r["capacity_confidence"] for r in result}
        assert confs == {"high", "medium"}

    def test_missing_key_filtered_out(self):
        items = [{"capacity_confidence": "high"}, {"other": "stuff"}]
        result = Confidence.at_least(items, "low")
        assert len(result) == 1
        assert result[0]["capacity_confidence"] == "high"

    def test_empty_list(self):
        assert Confidence.at_least([], "high") == []

    def test_prefers_top_level_confidence(self):
        items = [
            {"confidence": "high", "capacity_confidence": "low"},
            {"confidence": "low", "capacity_confidence": "high"},
        ]
        result = Confidence.at_least(items, "high")
        assert len(result) == 1
        assert result[0]["confidence"] == "high"

    def test_falls_back_to_capacity_confidence(self):
        items = [{"capacity_confidence": "medium"}]
        result = Confidence.at_least(items, "medium")
        assert len(result) == 1

    def test_rejects_unknown_level(self):
        import pytest

        items = [{"confidence": "high"}]
        with pytest.raises(ValueError, match="unknown confidence level"):
            Confidence.at_least(items, "hihg")
        with pytest.raises(ValueError, match="unknown confidence level"):
            Confidence.at_least(items, "")
