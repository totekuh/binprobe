"""Finding tier classification.

Assigns a ``finding_tier`` to each candidate based on existing signals:
capacity confidence, guard type, allocation estimation, and JNI context.
"""


def classify_tier(candidate: dict) -> str:
    """Return one of: confirmed-bounded, confirmed-local, suspected, needs-context."""
    guard_type = candidate.get("guard_type", "")
    cap_conf = candidate.get("capacity_confidence", "low")
    estimated = candidate.get("allocation_estimated", False)
    jni_boundary = candidate.get("jni_boundary", False)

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


def enrich_tiers(candidates: list[dict]) -> None:
    """Add ``finding_tier`` to each candidate dict in place."""
    for cand in candidates:
        cand["finding_tier"] = classify_tier(cand)
