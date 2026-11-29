"""Unguarded-copy checker: a sink with known capacity but no guard on the length.

No solver needed: this is a set-intersection check on the backward slices.
Alloc-bounded suppression: when the destination was just allocated with the same
variable size as the copy length (``ptr = malloc(n); memcpy(ptr, src, n)``),
the allocation IS the bound -- the finding is tagged and downgraded, not dropped.
"""

from ..analysis.allocs import ALLOC_SPECS, SKIP_ALLOCATORS, _is_allocator
from ..analysis.dataflow import backward_slice
from ..ir.model import input_vn, op_output_vn
from . import CheckContext, Checker


class UnguardedCopyChecker(Checker):
    """No dominating branch constrains the copy length."""

    name = "unguarded"
    scope = "sink"

    def check(self, ctx: CheckContext) -> list[dict]:
        dom, sliced, _, len_vns, _ = ctx.require_sink_fields()
        has_touching = False
        for cbr_block, _, _, cond_vn in ctx.branches:
            if not dom.dominates(cbr_block, ctx.sink_block):
                continue
            if sliced(cond_vn) & len_vns:
                has_touching = True
                break
        if has_touching and ctx.solver_found_upper_bound:
            return []
        # Unguarded: check for alloc-bounded suppression before emitting.
        return [_maybe_tag_alloc_bounded(ctx)]


def _alloc_size_vns(callee, args):
    """Varnode ids of the allocator's size argument(s), or empty set.

    Known allocators use their spec'd size (and count) positions; unknown
    ``alloc``-substring wrappers check every variable argument.
    """
    if callee in SKIP_ALLOCATORS:
        return set()
    spec = ALLOC_SPECS.get(callee)
    if spec is not None:
        indices = [spec["size"]]
        if "count" in spec:
            indices.append(spec["count"])
        out = set()
        for idx in indices:
            if idx < len(args):
                v = input_vn(args[idx])
                if v is not None:
                    out.add(v)
        return out
    # Unknown wrapper: any variable arg could be the size.
    return {input_vn(a) for a in args if input_vn(a) is not None}


def _is_alloc_bounded(ctx):
    """True when the sink's dest comes from an allocator sized by the copy length.

    Pattern: ``ptr = malloc(n); memcpy(ptr, src, n)`` -- the allocation IS the
    bound, so the copy can never overflow.  Checks both direct SSA identity
    (same varnode) and backward-slice convergence (e.g. length is ZEXT of the
    alloc size arg).
    """
    sink = ctx.sink
    if sink.dest_vn is None or sink.length_vn is None:
        return False
    if ctx.length_multiplier != 1:
        return False  # product sinks need more complex reasoning

    func = ctx.func
    dest_slice, _ = backward_slice(func, sink.dest_vn)
    len_vns = ctx.len_vns  # already computed backward slice of length

    for call in func.calls:
        callee = call.get("callee") or ""
        if not _is_allocator(callee):
            continue
        seq = call["seq"]
        ret_vn = op_output_vn(func.op(seq))
        if ret_vn is None or ret_vn not in dest_slice:
            continue
        # Dest traces to this allocator's return -- now check size match.
        size_vns = _alloc_size_vns(callee, call.get("args", []))
        if not size_vns:
            continue
        # Direct SSA match: the alloc size arg IS the copy length.
        if sink.length_vn in size_vns:
            return True
        # Slice match: the alloc size varnode is reachable from the length.
        if size_vns & len_vns:
            return True
    return False


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


def _maybe_tag_alloc_bounded(ctx):
    """Build an unguarded candidate; tag + downgrade when alloc-bounded."""
    cand = _unguarded_candidate(ctx)
    if _is_alloc_bounded(ctx):
        cand["alloc_bounded"] = True
        cand["capacity_confidence"] = "low"
    return cand


def _unguarded_candidate(ctx):
    return {
        "function": ctx.func.name,
        "alloc_size": ctx.capacity,
        "alloc_hex": hex(ctx.capacity),
        "guard_const": None,
        "guard_hex": None,
        "gap": None,
        "alloc_line": ctx.alloc_line,
        "guard_line": None,
        "alloc_call": ctx.cap_detail,
        "guard_check": "no bounds check",
        "file": ctx.func.path,
        "func_addr_hex": hex(_addr_int(ctx.func.entry)),
        "sink": ctx.sink.callee,
        "sink_addr": _addr_int(ctx.func.op(ctx.sink.seq).get("addr")),
        "cmp_op": None,
        "signed": False,
        "inclusive": False,
        "width_bits": ctx.width_bytes * 8,
        "capacity_source": ctx.cap_source,
        "capacity_confidence": ctx.cap_conf.name,
        "guard_type": "none",
        "z3_status": "not_applicable",
        "z3_witness": None,
    }
