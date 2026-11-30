"""Finding tier and top-level confidence classification.

Assigns a ``finding_tier`` and a unified ``confidence`` to each candidate
based on existing signals: capacity confidence, guard type, allocation
estimation, JNI context, and the tier itself.
"""

from binprobe.confidence import Confidence


def classify_tier(candidate: dict) -> str:
    """Return one of: confirmed-bounded, confirmed-local, suspected, needs-context."""
    guard_type = candidate.get("guard_type", "")
    cap_conf = candidate.get("capacity_confidence", Confidence.low)
    estimated = candidate.get("allocation_estimated", False)
    jni_boundary = candidate.get("jni_boundary", False)

    if candidate.get("lut_pattern", False):
        return "suspected"

    if jni_boundary:
        return "needs-context"

    if guard_type == "cmd_injection":
        return "needs-context"

    if candidate.get("unsigned_wrap_artifact"):
        return "suspected"

    if estimated or cap_conf == Confidence.low:
        return "suspected"

    if guard_type == "int_overflow":
        if cap_conf in (Confidence.high, Confidence.medium):
            return "confirmed-local"
        return "suspected"

    if cap_conf == Confidence.high:
        if guard_type in ("wrong_bound", "store_extent"):
            return "confirmed-bounded"
        return "confirmed-local"

    if cap_conf == Confidence.medium:
        return "confirmed-local"

    return "suspected"


_TIER_TO_CONFIDENCE: dict[str, str] = {
    "confirmed-bounded": Confidence.high,
    "confirmed-local": Confidence.medium,
    "suspected": Confidence.low,
    "needs-context": Confidence.low,
}


def classify_confidence(candidate: dict) -> str:
    """Derive a unified confidence from ``finding_tier``."""
    tier = candidate.get("finding_tier")
    return _TIER_TO_CONFIDENCE.get(tier, Confidence.low) if tier is not None else Confidence.low


def enrich_tiers(candidates: list[dict]) -> None:
    """Add ``finding_tier`` to each candidate dict in place."""
    for cand in candidates:
        cand["finding_tier"] = classify_tier(cand)


def enrich_confidence(candidates: list[dict]) -> None:
    """Add top-level ``confidence`` to each candidate dict in place.

    Must be called after :func:`enrich_tiers` so ``finding_tier`` is set.
    """
    for cand in candidates:
        cand["confidence"] = classify_confidence(cand)
