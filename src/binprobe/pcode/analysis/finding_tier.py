"""Finding tier and top-level confidence classification.

Assigns a ``finding_tier`` and a unified ``confidence`` to each candidate
based on existing signals: capacity confidence, guard type, allocation
estimation, JNI context, and the tier itself.
"""

from binprobe.confidence import Confidence

# Guard types whose detection is high-confidence by construction (exhaustive
# analysis or a Z3 proof).  Used only as a defensive fallback when a candidate
# somehow lacks an explicit ``detection_confidence`` (real candidates always
# carry one).  Deliberately excludes ``cmd_injection`` (CWE-78 / SARIF note)
# and ``int_overflow`` so a missing signal cannot over-promote them, and
# excludes the removed ``store_extent`` checker.
_HIGH_DETECTION_GUARDS = frozenset({"wrong_bound", "loop_copy"})


def classify_tier(candidate: dict) -> str:
    """Return one of: confirmed-bounded, confirmed-local, suspected, needs-context.

    Uses two independent axes: ``detection_confidence`` (how certain we are
    about the vulnerable pattern) and ``capacity_confidence`` (how certain we
    are about the buffer size).  Earlier flags (LUT, JNI, unsigned-wrap) can
    override the matrix.

    Every checker sets ``detection_confidence`` on the candidate (the
    ``Candidate`` default is ``high``, and checkers that are less certain lower
    it explicitly), so this fallback is defensive.  When it is genuinely absent
    we infer ``high`` only for guard types whose detection is high-confidence by
    construction (``wrong_bound``/``loop_copy`` — exhaustive or Z3-proven write
    overflows).  Every other class — including ``cmd_injection`` (CWE-78 / SARIF
    ``note``) and ``int_overflow`` — defaults to ``medium`` so a missing signal
    can never promote a low-severity or less-certain finding to
    ``confirmed-bounded``/``high``.
    """
    cap_conf = candidate.get("capacity_confidence", Confidence.low)
    det_conf = candidate.get("detection_confidence")
    if det_conf is None:
        det_conf = (
            Confidence.high
            if candidate.get("guard_type") in _HIGH_DETECTION_GUARDS
            else Confidence.medium
        )
    jni_boundary = candidate.get("jni_boundary", False)

    if candidate.get("lut_pattern", False):
        return "suspected"
    if jni_boundary:
        return "needs-context"
    if candidate.get("unsigned_wrap_artifact"):
        return "suspected"
    if candidate.get("capacity_suspect_ratio"):
        return "suspected"

    # 2D matrix: detection_confidence × capacity_confidence
    #              cap=high    cap=medium    cap=low(>0)    cap=low(=0)
    # det=high     bounded     bounded       local          local(unguarded)
    # det=medium   local       local         suspected      suspected
    #
    # "No bounds check" (guard_type=none) at det=high is a strong enough signal
    # for confirmed-local even without known capacity: the absence of a guard is
    # the finding, not the guard-vs-capacity mismatch.
    has_cap = candidate.get("alloc_size", 0) > 0
    is_unguarded = candidate.get("guard_type") == "none"

    if det_conf == Confidence.high:
        if cap_conf in (Confidence.high, Confidence.medium):
            return "confirmed-bounded"
        # "No bounds check" at det=high with known capacity: the absence of a
        # guard proves the overflow. Without capacity, the guard absence is
        # still a strong signal — confirmed-local (medium).
        cap_low_plausible = cap_conf == Confidence.low and candidate.get("alloc_size", 0) > 8
        if is_unguarded and has_cap and not cap_low_plausible:
            return "confirmed-bounded"
        if is_unguarded:
            return "confirmed-local"
        if has_cap:
            return "confirmed-local"
        return "suspected"

    # det_conf == medium (or unset)
    if cap_conf in (Confidence.high, Confidence.medium):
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
