"""Capacity-confidence levels used across CLI and analysis."""

import enum

# Module-level constant (not a class attribute: Enum would treat a dict value in
# the class body as a member). Hoisted out of rank() so it is built once.
_RANKS = {"high": 3, "medium": 2, "low": 1}


class Confidence(str, enum.Enum):
    high = "high"
    medium = "medium"
    low = "low"

    @classmethod
    def rank(cls, level):
        key = level.value if isinstance(level, cls) else level
        return _RANKS.get(key, 0)

    @classmethod
    def at_least(cls, items, min_level):
        threshold = cls.rank(min_level)
        if threshold == 0:
            raise ValueError(f"unknown confidence level: {min_level!r}")
        return [
            c
            for c in items
            if cls.rank(c.get("confidence") or c.get("capacity_confidence", "")) >= threshold
        ]
