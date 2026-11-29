"""Finding tier and top-level confidence classification.

Assigns a ``finding_tier`` and a unified ``confidence`` to each candidate
based on existing signals: capacity confidence, guard type, allocation
estimation, JNI context, and the tier itself.
"""


def classify_tier(candidate: dict) -> str:
    """Return one of: confirmed-bounded, confirmed-local, suspected, needs-context."""
    guard_type = candidate.get("guard_type", "")
    cap_conf = candidate.get("capacity_confidence", "low")
    estimated = candidate.get("allocation_estimated", False)
    jni_boundary = candidate.get("jni_boundary", False)

    if candidate.get("lut_pattern", False):
        return "suspected"

    if jni_boundary:
        return "needs-context"

    if guard_type == "cmd_injection":
        return "needs-context"

    # Unsigned-wrap artifacts from Z3 bitvector maximisation are not real
    # overflows — the gap is near UINT_MAX, not a plausible byte count.
    if candidate.get("unsigned_wrap_artifact"):
        return "suspected"

    if estimated or cap_conf == "low":
        return "suspected"

    if guard_type == "int_overflow":
        if cap_conf in ("high", "medium"):
            return "confirmed-local"
        return "suspected"

    if cap_conf == "high":
        if guard_type in ("wrong_bound", "store_extent"):
            return "confirmed-bounded"
        return "confirmed-local"

    if cap_conf == "medium":
        return "confirmed-local"

    return "suspected"


_TIER_TO_CONFIDENCE = {
    "confirmed-bounded": "high",
    "confirmed-local": "medium",
    "suspected": "low",
    "needs-context": "low",
}


def classify_confidence(candidate: dict) -> str:
    """Derive a unified confidence from ``finding_tier``.

    The tier already synthesises capacity confidence, guard type, allocation
    estimation, and JNI context — so it is the single authoritative signal.
    Falls back to ``capacity_confidence`` when no tier is set, and to
    ``"low"`` when neither is available.
    """
    tier = candidate.get("finding_tier")
    if tier is not None:
        return _TIER_TO_CONFIDENCE.get(tier, "low")
    # Fallback when called before enrich_tiers — use capacity_confidence.
    return candidate.get("capacity_confidence", "low")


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
