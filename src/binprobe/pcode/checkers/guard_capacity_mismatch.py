"""Guard-capacity mismatch checker (CWE-787).

Z3-based: a guard exists but admits more bytes than the buffer holds.
"""

import logging

from ..candidate import Candidate
from ..ir.model import input_vn
from ..solving.helpers import _root_vn, addr_int, build_len_idx_map, determine_polarity
from ..solving.solver import check_guard_overflow
from . import CheckContext, Checker

log = logging.getLogger(__name__)

# Overflow bytes above this threshold are unsigned-wrap artifacts from the Z3
# bitvector model, not real overflows.  No real buffer overflow produces 1+ GB.
_WRAP_ARTIFACT_THRESHOLD = 0x40000000
_GAP_RATIO_THRESHOLD = 256


def _solver_candidate(ctx, cmp_op, result, capacity: int, width_bytes: int):
    guard_const = result["guard_const"]
    max_len = result["max_len"]
    signed = result["signed"]
    inclusive = result["inclusive"]
    gap = max_len - capacity
    cap_conf = ctx.cap_conf.name

    # Detect unsigned-wrap artifacts: when the Z3-maximised length wraps the
    # bitvector, the gap is astronomically large (near UINT_MAX).  These are
    # signed/unsigned comparison mismatches, not real overflows.
    wrap_artifact = gap > _WRAP_ARTIFACT_THRESHOLD and guard_const >= capacity and not signed
    if wrap_artifact:
        cap_conf = "low"
        log.debug(
            "unsigned wrap artifact in %s: gap=%d (0x%x)",
            ctx.func.name,
            gap,
            gap,
        )

    sink_addr = addr_int(ctx.func.op(ctx.sink.seq).get("addr"))
    cand = Candidate.from_func(
        ctx.func,
        sink_addr=sink_addr,
        alloc_size=capacity,
        alloc_hex=hex(capacity),
        guard_const=guard_const,
        guard_hex=hex(guard_const),
        gap=gap,
        alloc_line=ctx.alloc_line,
        guard_line=addr_int(cmp_op.get("addr")),
        alloc_call=ctx.cap_detail,
        guard_check=(
            f"{cmp_op['op']} bound {hex(guard_const)} "
            f"{'<=' if inclusive else '<'} capacity {hex(capacity)}"
        ),
        sink=ctx.sink.callee,
        cmp_op=result["cmp_op"],
        signed=signed,
        inclusive=inclusive,
        width_bits=width_bytes * 8,
        capacity_source=ctx.cap_source,
        capacity_confidence=cap_conf,
        guard_type="wrong_bound",
        z3_status="sat",
        z3_witness=result["witness"],
    )
    if wrap_artifact:
        cand.unsigned_wrap_artifact = True
    elif capacity > 0 and gap > 0 and not signed and gap // capacity > _GAP_RATIO_THRESHOLD:
        cand.capacity_suspect_ratio = True
        cand.capacity_confidence = "low"
    elif signed and gap > _WRAP_ARTIFACT_THRESHOLD and guard_const < capacity:
        cand.capacity_suspect_ratio = True
        cand.capacity_confidence = "low"
    return cand


class GuardCapacityMismatchChecker(Checker):
    """Z3-based: a guard exists but admits more bytes than the buffer holds."""

    name = "guard-mismatch"
    scope = "sink"

    def check(self, ctx: CheckContext) -> list:
        dom, sliced, capacity, len_vns, width_bytes = ctx.require_sink_fields()
        out: list = []
        mult = ctx.length_multiplier
        effective_cap = capacity // mult if mult > 1 else capacity
        for cbr_block, false_block, true_block, cond_vn in ctx.branches:
            if not dom.dominates(cbr_block, ctx.sink_block):
                continue
            sink_on_true = determine_polarity(dom, true_block, false_block, [ctx.sink_block])
            if sink_on_true is None:
                continue

            guard_vns = sliced(cond_vn)
            if guard_vns is None:
                continue
            len_idx_map = build_len_idx_map(ctx.compare_list, guard_vns, len_vns, sliced=sliced)
            best = None
            for seq, li in len_idx_map:
                cmp_op = ctx.func.ops[seq] if seq < len(ctx.func.ops) else None
                if cmp_op is None:
                    continue
                if ctx.dispatch_vars:
                    bound_idx = 1 - li
                    bound_vn = input_vn(cmp_op.get("inputs", [])[bound_idx])
                    if bound_vn and _root_vn(ctx.func, bound_vn) in ctx.dispatch_vars:
                        continue
                result = check_guard_overflow(
                    ctx.func,
                    cmp_op,
                    li,
                    cond_vn,
                    sink_on_true,
                    effective_cap,
                    width_bytes * 8,
                    len_idx_map,
                    resolve_callee=ctx.resolve_callee,
                    resolve_param=ctx.resolve_param,
                    dom=ctx.dom,
                )
                if result == "no_upper_bound":
                    continue
                if result is None:
                    ctx.solver_found_upper_bound = True
                    continue
                ctx.solver_found_upper_bound = True
                if mult > 1:
                    result["max_len"] = result["max_len"] * mult
                    result["witness"] = result["witness"] * mult
                cand = _solver_candidate(ctx, cmp_op, result, capacity, width_bytes)
                if best is None or cand.gap > best.gap:
                    best = cand
            if best is not None:
                out.append(best)
        return out
