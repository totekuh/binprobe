"""Unguarded-copy checker: a sink with no guard on the length.

No solver needed: this is a set-intersection check on the backward slices.
Does NOT require capacity — "no bounds check" is true regardless of buffer size.
Capacity is used only for reporting metadata, not detection logic.

Alloc-bounded suppression: when the destination was just allocated with the same
variable size as the copy length (``ptr = malloc(n); memcpy(ptr, src, n)``),
the allocation IS the bound -- the finding is tagged and downgraded, not dropped.
"""

from ..analysis.allocs import alloc_size_vns, find_alloc_for_dest
from ..candidate import Candidate
from ..solving.bounds import value_upper_bound
from ..solving.helpers import addr_int
from . import CheckContext, Checker

_SELF_LIMITING_SINKS = frozenset(
    {
        "snprintf",
        "vsnprintf",
        "__snprintf_chk",
        "__vsnprintf_chk",
    }
)


class UnguardedCopyChecker(Checker):
    """No dominating branch constrains the copy length."""

    name = "unguarded"
    scope = "sink"

    def check(self, ctx: CheckContext) -> list:
        dom, sliced, len_vns, _ = ctx.require_sink_fields_no_cap()
        has_touching = False
        for cbr_block, _, _, cond_vn in ctx.branches:
            if not dom.dominates(cbr_block, ctx.sink_block):
                continue
            cond_slice = sliced(cond_vn)
            if cond_slice is None:
                # Slice too large — can't prove there's no guard; suppress.
                return []
            if cond_slice & len_vns:
                has_touching = True
                break
        if has_touching and ctx.solver_found_upper_bound:
            return []
        # Static length bound: suppress when provable upper bound fits capacity.
        if _length_fits_capacity(ctx):
            return []
        # Self-limiting sinks (snprintf): length arg IS the write bound.
        if getattr(ctx.sink, "callee", None) in _SELF_LIMITING_SINKS:
            return []
        # Unguarded: check for alloc-bounded suppression before emitting.
        return [_maybe_tag_alloc_bounded(ctx)]


def _length_fits_capacity(ctx):
    """True when the length's static upper bound is at most the capacity."""
    cap = ctx.capacity
    if cap is None or cap <= 0 or ctx.sink.length_vn is None:
        return False
    ub = value_upper_bound(ctx.func, ctx.sink.length_vn, ctx.width_bytes * 8)
    if ub is None:
        return False
    effective_cap = cap // ctx.length_multiplier if ctx.length_multiplier > 1 else cap
    return ub <= effective_cap


def _is_alloc_bounded(ctx):
    """True when the sink's dest comes from an allocator sized by the copy length."""
    sink = ctx.sink
    if sink.dest_vn is None or sink.length_vn is None:
        return False
    if ctx.length_multiplier != 1:
        return False
    for call, _, _ in find_alloc_for_dest(ctx.func, sink.dest_vn):
        size_vns = alloc_size_vns(call.get("callee", ""), call.get("args", []))
        if not size_vns:
            continue
        if sink.length_vn in size_vns or (size_vns & ctx.len_vns):
            return True
    return False


def _maybe_tag_alloc_bounded(ctx):
    """Build an unguarded candidate; tag + downgrade when alloc-bounded."""
    cand = _unguarded_candidate(ctx)
    if _is_alloc_bounded(ctx):
        cand.alloc_bounded = True
        cand.capacity_confidence = "low"
    return cand


def _unguarded_candidate(ctx):
    sa = addr_int(ctx.func.op(ctx.sink.seq).get("addr"))
    cap = ctx.capacity or 0
    cap_conf = ctx.cap_conf.name if ctx.cap_conf else "low"
    return Candidate.from_func(
        ctx.func,
        sink_addr=sa,
        alloc_size=cap,
        alloc_hex=hex(cap),
        alloc_line=ctx.alloc_line,
        alloc_call=ctx.cap_detail or "unknown",
        guard_check="no bounds check",
        sink=ctx.sink.callee,
        width_bits=ctx.width_bytes * 8,
        capacity_source=ctx.cap_source or "unknown",
        capacity_confidence=cap_conf,
        guard_type="none",
    )
