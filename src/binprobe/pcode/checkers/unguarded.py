"""Unguarded-copy checker: a sink with known capacity but no guard on the length.

No solver needed: this is a set-intersection check on the backward slices.
"""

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
        if not has_touching:
            return [_unguarded_candidate(ctx)]
        if ctx.solver_found_upper_bound:
            return []
        return [_unguarded_candidate(ctx)]


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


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
