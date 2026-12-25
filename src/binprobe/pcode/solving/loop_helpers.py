"""Helper functions for loop-copy overflow detection.

Split from ``loop_sinks.py`` to stay within the 400-line file limit.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ..analysis.dataflow import (
    SliceTooLarge,
    backward_slice,
    classify_phi_inputs,
)
from ..ir.model import input_const, input_vn
from .helpers import _root_vn, build_len_idx_map
from .solver import check_guard_overflow, compare_ops

log = logging.getLogger(__name__)

if TYPE_CHECKING:
    from ..ir.cfg import Dominators
    from ..ir.model import Func


def z3_check_loop_bound(
    func,
    initial_vn,
    header_id,
    dom,
    branches,
    sliced,
    capacity,
    per_iter,
    width_bits,
    bound_vn=None,
):
    """Z3-verify whether dominating guards bound the loop counter.

    Returns one of:

    - ``"unbounded"`` — no dominating guard restricts the counter;
    - ``"tight"`` — a guard provably prevents overflow of the *known* buffer;
    - ``"unknown_capacity"`` — a guard restricts the counter but the buffer
      capacity could not be recovered, so we cannot prove the guard is tight
      (emit a low-confidence finding rather than drop it);
    - a dict with a Z3 witness when a known-capacity guard is insufficient.
    """
    if not branches or not sliced:
        return "unbounded"
    no_capacity = capacity is None or capacity <= 0
    try:
        counter_slice = sliced(initial_vn)
    except (SliceTooLarge, TypeError):
        return "unbounded"
    if counter_slice is None:
        return "unbounded"

    bound_slice = None
    if bound_vn:
        try:
            bound_slice = sliced(bound_vn)
        except (SliceTooLarge, TypeError):
            pass

    safe_iters = capacity // per_iter if per_iter > 0 and not no_capacity else 0
    cmp_list = compare_ops(func)

    for cbr_block, _false_b, true_b, cond_vn in branches:
        if cbr_block == header_id:
            continue
        if not dom.dominates(cbr_block, header_id):
            continue
        cond_slice = sliced(cond_vn)
        if cond_slice is None:
            continue
        counter_hit = bool(cond_slice & counter_slice)
        bound_hit = bound_slice and bool(cond_slice & bound_slice)
        if not counter_hit and not bound_hit:
            continue

        cond_op = func.def_op(cond_vn)
        if cond_op is None:
            continue

        matched_slice = counter_slice if counter_hit else bound_slice
        len_idx_map = build_len_idx_map(cmp_list, cond_slice, matched_slice)
        if not len_idx_map:
            continue

        first_key = next(iter(len_idx_map))
        len_idx = first_key[1]
        sink_on_true = dom.dominates(true_b, header_id)

        # Without capacity, use a large value so any real guard restricts it.
        query_cap = safe_iters if not no_capacity else 0x7FFFFFFF
        result = check_guard_overflow(
            func,
            cond_op,
            len_idx,
            cond_vn,
            sink_on_true,
            query_cap,
            width_bits,
            len_idx_map,
        )
        if result is None:
            # Guard provably prevents overflow at query_cap.
            if no_capacity:
                # A real guard restricts the counter, but we don't know the
                # buffer size — can't claim "tight". Report low-confidence
                # instead of silently dropping a possibly-overflowing loop.
                return "unknown_capacity"
            return "tight"
        if isinstance(result, dict):
            if no_capacity:
                # Guard permits more than the sentinel cap and buffer size is
                # unknown — surface as low-confidence rather than drop.
                return "unknown_capacity"
            result["witness"] = result["max_len"] * per_iter + 1
            return result
        # "no_upper_bound" — this guard doesn't restrict, try next
    return "unbounded"


def dest_initial_vn(
    func: Func, header_id: int, store_seqs: list[int], dom: Dominators
) -> str | None:
    """Follow STORE dest through phi to find the initial (non-iterated) pointer."""
    if not store_seqs:
        return None
    store_op = func.ops[store_seqs[0]]
    dest_vn: str | None = input_vn(store_op["inputs"][1]) if len(store_op["inputs"]) >= 2 else None
    if dest_vn is None:
        return None
    dest_op = func.def_op(dest_vn)
    if dest_op is None or dest_op["op"] != "MULTIEQUAL":
        return dest_vn
    initial_vn, _ = classify_phi_inputs(func, dest_op, header_id, dom)
    return initial_vn if initial_vn is not None else dest_vn


def counter_is_variable(func: Func, initial_vn: str) -> bool:
    """True when the initial counter derives from runtime-variable input."""
    try:
        vns, _consts = backward_slice(func, initial_vn)
    except SliceTooLarge:
        return True
    for vn_id in vns:
        dop = func.def_op(vn_id)
        if dop is None:
            storage = func.storage(vn_id)
            if storage.get("kind") in ("register", "stack"):
                return True
            continue
        if dop["op"] in ("LOAD", "CALL", "CALLIND"):
            return True
    return False


def is_alloc_bounded(func: Func, initial_vn: str, dest_vn: str | None) -> bool:
    """True when the dest buffer was allocated with a size matching the counter.

    Pattern: ``ptr = alloc(n); for(i=0;i<n;i++) ptr[i]=src[i]``. The
    allocation IS the bound.  Requires the shared source to be an allocator
    return — a shared parameter alone does NOT prove alloc-bounded (the
    length field and dest buffer may be in the same struct but independently
    sized, as in CVE-2020-12653).
    """
    if dest_vn is None:
        return False
    from ..analysis.allocs import alloc_size_vns, find_alloc_for_dest

    try:
        cnt_vns, _ = backward_slice(func, initial_vn)
    except SliceTooLarge:
        return False
    for call, _, _ in find_alloc_for_dest(func, dest_vn):
        svns = alloc_size_vns(call.get("callee", ""), call.get("args", []))
        if svns & cnt_vns:
            return True
    return False


def shares_param(func: Func, initial_vn: str, dest_vn: str | None) -> bool:
    """True when counter and dest backward slices share a function parameter.

    When both the loop counter and destination pointer derive from the same
    parameter, the copy is typically bounded by the caller's data structure.
    Used to downgrade confidence, not suppress — CVE-2020-12653 also matches
    this pattern (length field and data buffer in the same struct).
    """
    if dest_vn is None:
        return False
    try:
        cnt_vns, _ = backward_slice(func, initial_vn)
        dst_vns, _ = backward_slice(func, dest_vn)
    except SliceTooLarge:
        return False
    shared = cnt_vns & dst_vns
    for vn_id in shared:
        if func.def_op(vn_id) is None:
            storage = func.storage(vn_id)
            if storage.get("kind") in ("register", "stack"):
                return True
    return False


def dest_stride(
    func: Func,
    store_seqs: list[int],
    store_sizes: list[int],
    header_id: int,
    dom: Dominators,
) -> bool | None:
    """Check whether the dest pointer advances by a constant matching the store size.

    Returns True (constant stride, copy loop), False (variable stride, struct
    iteration), or None (can't determine — keep the finding conservatively).
    """
    if not store_seqs:
        return None
    store_op = func.ops[store_seqs[0]]
    dest_vn: str | None = input_vn(store_op["inputs"][1]) if len(store_op["inputs"]) >= 2 else None
    if dest_vn is None:
        return None

    dest_op = func.def_op(dest_vn)
    if dest_op is None or dest_op["op"] != "MULTIEQUAL":
        return None

    _, iterated_vn = classify_phi_inputs(func, dest_op, header_id, dom)
    if iterated_vn is None:
        return None

    # Follow through COPY/CAST/INT_ZEXT/INT_SEXT to find the stride op.
    root_vn = _root_vn(func, iterated_vn)
    root_op = func.def_op(root_vn)
    if root_op is None:
        return None

    opc = root_op["op"]
    if opc not in ("PTRADD", "INT_ADD"):
        return None

    inps = root_op.get("inputs", [])
    stride = None

    # For PTRADD(base, const_index, step): stride = const_index * step.
    # For PTRADD(base, var_index, step): can't distinguish copy from struct
    # iteration (both have step == store_size), return None (keep).
    # For INT_ADD(base, const): stride = const.
    if opc == "PTRADD" and len(inps) >= 3:
        idx_const = input_const(inps[1])
        step = input_const(inps[2])
        if idx_const is not None and idx_const > 0 and step:
            stride = idx_const * step
        else:
            return None  # variable index — can't determine
    elif opc == "INT_ADD":
        for inp in inps:
            c = input_const(inp)
            if c is not None and c > 0:
                stride = c
                break

    if stride is None:
        return None  # can't determine

    per_iter = sum(store_sizes)
    if stride in store_sizes or stride == per_iter:
        return True  # constant stride matching store size = copy loop
    return False  # constant but mismatched = struct iteration
