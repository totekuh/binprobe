"""Guard-capacity mismatch checker (CWE-787).

Z3-based: a guard exists but admits more bytes than the buffer holds.
"""

import logging

from ..ir.model import input_vn, op_output_vn
from ..solving.solver import check_guard_overflow
from . import CheckContext, Checker

log = logging.getLogger(__name__)

# Overflow bytes above this threshold are unsigned-wrap artifacts from the Z3
# bitvector model, not real overflows.  No real buffer overflow produces 1+ GB.
_WRAP_ARTIFACT_THRESHOLD = 0x40000000


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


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
    wrap_artifact = gap > _WRAP_ARTIFACT_THRESHOLD
    if wrap_artifact:
        cap_conf = "low"
        log.debug(
            "unsigned wrap artifact in %s: gap=%d (0x%x)",
            ctx.func.name,
            gap,
            gap,
        )

    cand = {
        "function": ctx.func.name,
        "alloc_size": capacity,
        "alloc_hex": hex(capacity),
        "guard_const": guard_const,
        "guard_hex": hex(guard_const),
        "gap": gap,
        "alloc_line": ctx.alloc_line,
        "guard_line": _addr_int(cmp_op.get("addr")),
        "alloc_call": ctx.cap_detail,
        "guard_check": (
            f"{cmp_op['op']} bound {hex(guard_const)} "
            f"{'<=' if inclusive else '<'} capacity {hex(capacity)}"
        ),
        "file": ctx.func.path,
        "func_addr_hex": hex(_addr_int(ctx.func.entry)),
        "sink": ctx.sink.callee,
        "sink_addr": _addr_int(ctx.func.op(ctx.sink.seq).get("addr")),
        "cmp_op": result["cmp_op"],
        "signed": signed,
        "inclusive": inclusive,
        "width_bits": width_bytes * 8,
        "capacity_source": ctx.cap_source,
        "capacity_confidence": cap_conf,
        "guard_type": "wrong_bound",
        "z3_status": "sat",
        "z3_witness": result["witness"],
    }
    if wrap_artifact:
        cand["unsigned_wrap_artifact"] = True
    return cand


class GuardCapacityMismatchChecker(Checker):
    """Z3-based: a guard exists but admits more bytes than the buffer holds."""

    name = "guard-mismatch"
    scope = "sink"

    def check(self, ctx: CheckContext) -> list[dict]:
        dom, sliced, capacity, len_vns, width_bytes = ctx.require_sink_fields()
        out: list[dict] = []
        mult = ctx.length_multiplier
        effective_cap = capacity // mult if mult > 1 else capacity
        for cbr_block, false_block, true_block, cond_vn in ctx.branches:
            if not dom.dominates(cbr_block, ctx.sink_block):
                continue
            if dom.dominates(true_block, ctx.sink_block):
                sink_on_true = True
            elif dom.dominates(false_block, ctx.sink_block):
                sink_on_true = False
            else:
                continue

            guard_vns = sliced(cond_vn)
            if guard_vns is None:
                continue  # slice too large — can't analyse this guard
            len_idx_map = {}
            best = None
            for cmp_op in ctx.compare_list:
                if op_output_vn(cmp_op) not in guard_vns:
                    continue
                cmp_inputs = cmp_op.get("inputs", [])
                if len(cmp_inputs) < 2:
                    continue
                in0 = input_vn(cmp_inputs[0])
                in1 = input_vn(cmp_inputs[1])
                in0_slice = sliced([in0]) if in0 else None
                in1_slice = sliced([in1]) if in1 else None
                hit0 = bool(in0_slice & len_vns) if in0_slice is not None else False
                hit1 = bool(in1_slice & len_vns) if in1_slice is not None else False
                if hit0 == hit1:
                    continue
                li = 0 if hit0 else 1
                len_idx_map[(cmp_op["seq"], li)] = True
                result = check_guard_overflow(
                    ctx.func,
                    cmp_op,
                    li,
                    cond_vn,
                    sink_on_true,
                    effective_cap,
                    width_bytes * 8,
                    len_idx_map,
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
                if best is None or cand["gap"] > best["gap"]:
                    best = cand
            if best is not None:
                out.append(best)
        return out
