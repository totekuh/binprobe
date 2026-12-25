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

from z3 import UGT, BitVec, BitVecVal, Not, Optimize, sat, unsat

from ..analysis.dataflow import SliceTooLarge, backward_slice
from ..analysis.noreturn import noreturn_blocks
from ..ir.cfg import Dominators
from ..ir.model import input_vn
from .bounds import ALL_COMPARE_OPS
from .helpers import build_len_idx_map, determine_polarity
from .solver import _build_condition

log = logging.getLogger(__name__)


def verify_path(func, sink, capacity, width_bits, dom=None):
    """Check if overflow is feasible through all dominating guards at once.

    Returns ``True`` if SAT (overflow feasible), ``False`` if UNSAT (false
    positive), ``None`` if no encodable constraints (trivially unguarded).
    """
    sink_block = func.block_of_seq.get(sink.seq)
    if sink_block is None:
        return None

    if dom is None:
        dead = noreturn_blocks(func)
        dom = Dominators(func, dead_preds=dead or None)
    try:
        len_vns, _ = backward_slice(func, sink.length_vn)
    except SliceTooLarge:
        log.warning("path_verify: length slice too large in %s, keeping candidate", func.name)
        return None
    all_cmp = [op for op in func.ops if op.get("op") in ALL_COMPARE_OPS]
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
        try:
            cond_slice, _ = backward_slice(func, cond_vn)
        except SliceTooLarge:
            log.debug("path_verify: guard slice too large, skipping branch")
            continue
        if not (cond_slice & len_vns):
            continue

        succ = func.blocks_by_id.get(cbr_block, {}).get("succ", [])
        if len(succ) != 2:
            log.debug("path_verify: skipping non-binary branch in block %s", cbr_block)
            continue
        false_block, true_block = succ
        if true_block == false_block:
            log.debug("path_verify: skipping no-op branch in block %s", cbr_block)
            continue
        sink_on_true = determine_polarity(dom, true_block, false_block, [sink_block])
        if sink_on_true is None:
            continue

        len_idx_map = build_len_idx_map(all_cmp, cond_slice, len_vns)

        # conservative_keep: a branch whose condition cannot be soundly encoded
        # must be left unconstrained, never narrowed (narrowing could flip a
        # real SAT to UNSAT and drop a true positive). Polarity = sink_on_true,
        # since a false-edge sink consumes the condition negated (Not(expr)).
        seen = set()
        expr = _build_condition(
            func,
            cond_vn,
            0,
            width,
            len_bv,
            len_idx_map,
            seen,
            symbolic=True,
            pol=sink_on_true,
            conservative_keep=True,
        )
        if expr is None:
            continue
        constraints.append(expr if sink_on_true else Not(expr))

    if not constraints:
        return None

    if capacity >= (1 << width_bits):
        return None

    opt = Optimize()
    opt.set("timeout", 10000)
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
