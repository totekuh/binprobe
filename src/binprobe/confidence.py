"""Capacity-confidence levels used across CLI and analysis."""

import enum


class Confidence(str, enum.Enum):
    high = "high"
    medium = "medium"
    low = "low"

    @classmethod
    def rank(cls, level):
        _ranks = {"high": 3, "medium": 2, "low": 1}
        key = level.value if isinstance(level, cls) else level
        return _ranks.get(key, 0)

    @classmethod
    def at_least(cls, items, min_level):
        threshold = cls.rank(min_level)
        return [
            c
            for c in items
            if cls.rank(c.get("confidence") or c.get("capacity_confidence", "")) >= threshold
        ]
