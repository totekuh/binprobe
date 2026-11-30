"""Shared cross-parameter guard utilities.

Functions for detecting when a dominating branch constrains a sibling
function parameter, used by both store_extent and unguarded_stores.
"""

from ..ir.model import op_output_vn
from .bounds import bound_operand_const, plausible_guard


def find_param_varnodes(func):
    """Map each function-input highvar to its set of varnode ids."""
    params = {}
    for vn_id, vinfo in func.varnodes.items():
        storage = vinfo.get("storage") or {}
        if storage.get("kind") not in ("register", "stack"):
            continue
        if vn_id in func.defmap:
            continue
        hv = vinfo.get("highvar", "")
        if not hv or hv == "UNNAMED":
            continue
        params.setdefault(hv, set()).add(vn_id)
    return params


def guard_reaches_writes(sliced, guard_param_vns, write_list):
    """True if the guarded param's varnodes appear in any write dest's slice."""
    for *_, dest_vn in write_list:
        if dest_vn is None:
            continue
        dest_slice = sliced(dest_vn)
        if dest_slice is None:
            continue  # slice too large — skip this dest
        if dest_slice & guard_param_vns:
            return True
    return False


def has_cross_param_guard(
    func, base_key, write_blocks, store_group, param_vns, dom, branches, sliced, cmp_list
):
    """True if a sibling parameter has a dominating guard with a plausible constant."""
    buf_param = base_key.split("/")[0]
    if buf_param not in param_vns:
        return False

    for cbr_block, _false_block, _true_block, cond_vn in branches:
        if not all(dom.dominates(cbr_block, wb) for wb in write_blocks):
            continue

        cond_slice = sliced(cond_vn)
        if cond_slice is None:
            continue  # slice too large — skip this branch

        for sib_name, sib_vns in param_vns.items():
            if sib_name == buf_param:
                continue
            if not (sib_vns & cond_slice):
                continue
            for cmp_op in cmp_list:
                if op_output_vn(cmp_op) not in cond_slice:
                    continue
                cmp_inputs = cmp_op.get("inputs", [])
                if len(cmp_inputs) < 2:
                    continue
                for idx in range(2):
                    bc = bound_operand_const(func, cmp_op, idx)
                    if bc is not None and plausible_guard(bc):
                        if len(param_vns) >= 3:
                            if not guard_reaches_writes(sliced, sib_vns, store_group):
                                continue
                        return True
    return False
