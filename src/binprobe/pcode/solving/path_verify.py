"""Path-feasibility verification via simultaneous Z3 guard encoding.

Encodes ALL dominating branch conditions between function entry and the
sink as a single Z3 query. If no length exceeding capacity satisfies all
guards simultaneously, the finding is a false positive.

Unlike the per-guard solver (``solver.py``), this encoder accepts symbolic
bounds: when a compare's bound operand has no recoverable constant, it
becomes a free ``BitVec`` — Z3 reasons about the relationship between
length and bound without knowing the bound's value. It also handles
equality/inequality ops (``INT_EQUAL``, ``INT_NOTEQUAL``) as path
constraints.
"""

import logging

from z3 import UGT, And, BitVec, BitVecVal, Not, Optimize, Or, sat, unsat

from ..analysis.dataflow import backward_slice
from ..analysis.noreturn import noreturn_blocks
from ..ir.cfg import Dominators
from ..ir.model import input_vn, op_output_vn
from .solver import (
    _MAX_WALK,
    _TRANSPARENT,
    COMPARE_OPS,
    _bound_operand_const,
    _z3_compare,
    plausible_guard,
)

log = logging.getLogger(__name__)

_ALL_CMP = COMPARE_OPS | {"INT_EQUAL", "INT_NOTEQUAL"}

_sym_id = 0


def _next_sym(prefix, width):
    global _sym_id
    _sym_id += 1
    return BitVec(f"{prefix}_{_sym_id}", width)


def _build_symbolic(func, vn_id, depth, width, len_bv, len_idx_map, seen):
    """Condition-tree encoder with symbolic bounds and equality support."""
    if vn_id is None or depth > _MAX_WALK or vn_id in seen:
        return None
    seen.add(vn_id)
    op = func.def_op(vn_id)
    if op is None:
        return None
    oc = op.get("op")
    inputs = op.get("inputs", [])

    if oc in _ALL_CMP:
        if len(inputs) < 2:
            return None
        seq = op["seq"]
        is_len_0 = len_idx_map.get((seq, 0), False)
        is_len_1 = len_idx_map.get((seq, 1), False)
        if is_len_0 == is_len_1:
            return None
        li = 0 if is_len_0 else 1
        bi = 1 - li
        bound_val = _bound_operand_const(func, op, bi)
        if bound_val is not None and plausible_guard(bound_val):
            bound_bv = BitVecVal(bound_val, width)
        else:
            bound_bv = _next_sym("bound", width)
        if oc == "INT_EQUAL":
            return len_bv == bound_bv
        if oc == "INT_NOTEQUAL":
            return len_bv != bound_bv
        return _z3_compare(oc, li, len_bv, bound_bv)

    if oc == "BOOL_NEGATE" and inputs:
        inner = _build_symbolic(
            func, input_vn(inputs[0]), depth + 1, width, len_bv, len_idx_map, seen
        )
        return Not(inner) if inner is not None else None

    if oc in _TRANSPARENT and inputs:
        return _build_symbolic(
            func, input_vn(inputs[0]), depth + 1, width, len_bv, len_idx_map, seen
        )

    if oc in {"INT_AND", "BOOL_AND", "INT_OR", "BOOL_OR"}:
        parts = []
        for sub in inputs:
            sv = input_vn(sub)
            if sv is None:
                continue
            expr = _build_symbolic(func, sv, depth + 1, width, len_bv, len_idx_map, seen)
            if expr is not None:
                parts.append(expr)
        if not parts:
            return None
        if len(parts) == 1:
            return parts[0]
        return And(*parts) if oc in {"INT_AND", "BOOL_AND"} else Or(*parts)

    return None


def verify_path(func, sink, capacity, width_bits):
    """Check if overflow is feasible through all dominating guards at once.

    Returns ``True`` if SAT (overflow feasible), ``False`` if UNSAT (false
    positive), ``None`` if no encodable constraints (trivially unguarded).
    """
    global _sym_id
    _sym_id = 0

    sink_block = func.block_of_seq.get(sink.seq)
    if sink_block is None:
        return None

    dead = noreturn_blocks(func)
    dom = Dominators(func, dead_preds=dead or None)
    len_vns, _ = backward_slice(func, sink.length_vn)
    all_cmp = [op for op in func.ops if op.get("op") in _ALL_CMP]
    width = width_bits
    len_bv = BitVec("length", width)

    constraints = []
    for fop in func.ops:
        if fop.get("op") != "CBRANCH":
            continue
        cbr_block = func.block_of_seq.get(fop["seq"])
        if cbr_block is None or not dom.dominates(cbr_block, sink_block):
            continue
        inputs = fop.get("inputs", [])
        if len(inputs) < 2:
            continue
        cond_vn = input_vn(inputs[1])
        if cond_vn is None:
            continue
        cond_slice, _ = backward_slice(func, cond_vn)
        if not (cond_slice & len_vns):
            continue

        false_block, true_block = func.blocks_by_id.get(cbr_block, {}).get("succ", [None, None])
        if true_block is not None and (
            dom.dominates(true_block, sink_block) or true_block == sink_block
        ):
            sink_on_true = True
        elif false_block is not None and (
            dom.dominates(false_block, sink_block) or false_block == sink_block
        ):
            sink_on_true = False
        else:
            continue

        guard_vns, _ = backward_slice(func, cond_vn)
        len_idx_map = {}
        for cmp_op in all_cmp:
            if op_output_vn(cmp_op) not in guard_vns:
                continue
            cmp_inputs = cmp_op.get("inputs", [])
            if len(cmp_inputs) < 2:
                continue
            in0 = input_vn(cmp_inputs[0])
            in1 = input_vn(cmp_inputs[1])
            hit0 = in0 in len_vns if in0 else False
            hit1 = in1 in len_vns if in1 else False
            if hit0 == hit1:
                continue
            len_idx_map[(cmp_op["seq"], 0 if hit0 else 1)] = True

        seen = set()
        expr = _build_symbolic(func, cond_vn, 0, width, len_bv, len_idx_map, seen)
        if expr is None:
            continue
        constraints.append(expr if sink_on_true else Not(expr))

    if not constraints:
        return None

    opt = Optimize()
    for c in constraints:
        opt.add(c)
    opt.add(UGT(len_bv, BitVecVal(capacity, width)))
    opt.maximize(len_bv)

    result = opt.check()
    if result == sat:
        witness = opt.model()[len_bv].as_long()
        log.debug("path verify SAT: witness=%d cap=%d", witness, capacity)
        return True
    if result == unsat:
        log.debug("path verify UNSAT: cap=%d", capacity)
        return False

    # Z3 unknown (timeout / resource limit) → conservative: keep candidate
    log.debug("path verify unknown: cap=%d", capacity)
    return True
