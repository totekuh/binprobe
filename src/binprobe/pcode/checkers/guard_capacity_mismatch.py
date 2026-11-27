"""Guard-capacity mismatch checker (CWE-787).

Z3-based: a guard exists but admits more bytes than the buffer holds.
"""

from ..ir.model import input_vn, op_output_vn
from ..solving.solver import check_guard_overflow
from . import CheckContext, Checker


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


def _solver_candidate(ctx, cmp_op, result):
    guard_const = result["guard_const"]
    max_len = result["max_len"]
    signed = result["signed"]
    inclusive = result["inclusive"]
    return {
        "function": ctx.func.name,
        "alloc_size": ctx.capacity,
        "alloc_hex": hex(ctx.capacity),
        "guard_const": guard_const,
        "guard_hex": hex(guard_const),
        "gap": max_len - ctx.capacity,
        "alloc_line": ctx.alloc_line,
        "guard_line": _addr_int(cmp_op.get("addr")),
        "alloc_call": ctx.cap_detail,
        "guard_check": (
            f"{cmp_op['op']} bound {hex(guard_const)} "
            f"{'<=' if inclusive else '<'} capacity {hex(ctx.capacity)}"
        ),
        "file": ctx.func.path,
        "func_addr_hex": hex(_addr_int(ctx.func.entry)),
        "sink": ctx.sink.callee,
        "sink_addr": _addr_int(ctx.func.op(ctx.sink.seq).get("addr")),
        "cmp_op": result["cmp_op"],
        "signed": signed,
        "inclusive": inclusive,
        "width_bits": ctx.width_bytes * 8,
        "capacity_source": ctx.cap_source,
        "capacity_confidence": ctx.cap_conf.name,
        "guard_type": "wrong_bound",
        "z3_status": "sat",
        "z3_witness": result["witness"],
    }


class GuardCapacityMismatchChecker(Checker):
    """Z3-based: a guard exists but admits more bytes than the buffer holds."""

    name = "guard-mismatch"
    scope = "sink"

    def check(self, ctx: CheckContext) -> list[dict]:
        out = []
        mult = ctx.length_multiplier
        effective_cap = ctx.capacity // mult if mult > 1 else ctx.capacity
        for cbr_block, false_block, true_block, cond_vn in ctx.branches:
            if not ctx.dom.dominates(cbr_block, ctx.sink_block):
                continue
            if ctx.dom.dominates(true_block, ctx.sink_block):
                sink_on_true = True
            elif ctx.dom.dominates(false_block, ctx.sink_block):
                sink_on_true = False
            else:
                continue

            guard_vns = ctx.sliced(cond_vn)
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
                hit0 = bool(ctx.sliced([in0]) & ctx.len_vns) if in0 else False
                hit1 = bool(ctx.sliced([in1]) & ctx.len_vns) if in1 else False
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
                    ctx.width_bytes * 8,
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
                cand = _solver_candidate(ctx, cmp_op, result)
                if best is None or cand["gap"] > best["gap"]:
                    best = cand
            if best is not None:
                out.append(best)
        return out
