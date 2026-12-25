"""Post-detection FP filters based on caller-site and operand-width constraints.

Applied to candidates after the checker fires, before final output. Two filters:

1. **Byte-width**: if the sink's length varnode is 1 byte, the maximum input is
   255. If the guard already bounds the length to <= capacity at that range,
   the candidate is spurious (signed-wrap FP).

2. **Caller-constant**: if the length traces to a function parameter and all
   callers pass constants, the maximum caller value caps the actual input range.
   If that max is below the guard's admitted max (or below min_trigger_value for
   int-overflow), the candidate is unreachable.
"""

from __future__ import annotations

import logging

from ..analysis.callers import caller_arg_constants

log = logging.getLogger(__name__)


def caller_suppresses_overflow(func, cand, caller_ctx, sink=None):
    """True if caller-site constants prove the overflow is unreachable.

    For int-overflow candidates: compares max(caller constants) against
    ``min_trigger_value``.  For guard-mismatch / unguarded candidates with
    a known sink: compares max(caller constants) against capacity.

    *sink* is the Sink namedtuple (needed for length_vn on CALL-based findings).
    """
    if caller_ctx is None:
        return False

    if cand.get("guard_type") == "int_overflow":
        return _caller_suppresses_int_overflow(func, cand, caller_ctx)

    if sink is not None and sink.length_vn is not None:
        return _caller_suppresses_copy(func, cand, caller_ctx, sink)

    return False


def width_suppresses_overflow(func, cand, sink=None):
    """True if the length operand is a byte (max 255) and capacity >= 255.

    When the length varnode is 1 byte wide, the maximum copy length is 255.
    If the buffer capacity is >= 255, no overflow is possible even without a
    guard — the finding is a signed-wrap or false-guard artifact.
    """
    if sink is None or sink.length_vn is None:
        return False
    vn_size = func.varnode_size(sink.length_vn)
    if vn_size is not None and vn_size == 1:
        cap = cand.get("alloc_size", 0)
        if cap >= 255:
            log.debug("width suppression: byte-width length, cap=%d >= 255", cap)
            return True
    return False


def _int_overflow_operand_vns(func, cand):
    """Varnodes of the wrapping size/count operand for *cand*'s allocator call.

    Re-derives the allocation arithmetic and returns ONLY the overflowing
    operand varnode(s) — never the allocator's unrelated args.  Matched to the
    candidate by callee name and allocator-call address.
    """
    # Local import avoids an import cycle at module load.
    from .helpers import addr_int
    from .int_overflow import _find_alloc_with_arith

    target_callee = cand.get("sink", "")
    target_addr = cand.get("sink_addr")
    vns = []
    for info in _find_alloc_with_arith(func):
        if info["callee"] != target_callee:
            continue
        if addr_int(info["addr"]) != target_addr:
            continue
        if info.get("var_vn"):
            vns.append(info["var_vn"])
        # var_vn2 only set for both-variable arithmetic, which carries no
        # min_trigger_value (suppression returns early), but include it so the
        # helper is correct for any caller.
        if info.get("var_vn2"):
            vns.append(info["var_vn2"])
    return vns


def _caller_suppresses_int_overflow(func, cand, caller_ctx):
    """Suppress only if callers always pass the WRAPPING operand below mtv.

    ``min_trigger_value`` is the magnitude of the overflowing size/count
    operand alone.  Checking every call arg (as a prior version did) let an
    unrelated small arg — a flag or index callers always pass low — trivially
    satisfy ``max < mtv`` and kill a genuine finding.  Only the operand that
    actually feeds the wrapping arithmetic is relevant.
    """
    mtv = cand.get("min_trigger_value")
    if mtv is None:
        return False

    for operand_vn in _int_overflow_operand_vns(func, cand):
        consts = caller_arg_constants(func, operand_vn, caller_ctx)
        if consts is not None and max(consts) < mtv:
            log.debug(
                "caller suppression (int-overflow): operand max caller=%d < min_trigger=%d",
                max(consts),
                mtv,
            )
            return True
    return False


def _caller_suppresses_copy(func, cand, caller_ctx, sink):
    """Check if all callers pass length values below capacity."""
    cap = cand.get("alloc_size", 0)
    if cap <= 0:
        return False
    consts = caller_arg_constants(func, sink.length_vn, caller_ctx)
    if consts is None:
        return False
    max_val = max(consts)
    if max_val <= cap:
        log.debug(
            "caller suppression (copy): max caller=%d <= cap=%d",
            max_val,
            cap,
        )
        return True
    return False
