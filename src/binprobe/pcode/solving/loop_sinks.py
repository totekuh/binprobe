"""Loop-copy overflow detection (CWE-120).

Detects STORE ops inside loop bodies where:
1. The STORE data comes from a LOAD in the same block (copy pattern),
2. The loop counter derives from an unchecked runtime value (param or LOAD),
3. No dominating guard upper-bounds the counter before the loop.

gcc inlines ``memcpy`` into byte-copy loops at higher optimization levels.
The pcode shows one STORE with a phi-merged pointer per iteration, which
``unguarded_stores`` (needs >=3 STOREs) misses.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ..analysis.dataflow import TRANSPARENT_OPS, classify_phi_inputs, walk_def_chain
from ..analysis.pointers import resolve_pointer
from ..candidate import Candidate
from ..ir.model import first_input_vn, input_const, input_vn
from .bounds import ALL_COMPARE_OPS
from .helpers import addr_int
from .loop_helpers import (
    counter_is_variable,
    dest_initial_vn,
    dest_stride,
    is_alloc_bounded,
    shares_param,
    z3_check_loop_bound,
)

if TYPE_CHECKING:
    from ..ir.cfg import Dominators
    from ..ir.model import Func

log = logging.getLogger(__name__)


def _loop_info(func: Func) -> list[tuple[int, int]]:
    """Return ``(header_block_id, body_block_id)`` for every copy loop."""
    pairs: list[tuple[int, int]] = []
    for blk in func.blocks:
        for src, tgt in blk.get("back_edges", []):
            tgt_blk = func.blocks_by_id.get(tgt)
            if tgt_blk is None or not tgt_blk.get("loop_header"):
                continue
            pairs.append((tgt, src))
    return pairs


def _copy_stores_in_block(func: Func, block_id: int) -> list[tuple[int, int]]:
    """STORE ops whose data comes from a LOAD in the same block.

    Returns ``[(store_seq, store_size), ...]``.
    """
    blk = func.blocks_by_id.get(block_id)
    if blk is None:
        return []
    load_outputs: set[str] = set()
    for seq in blk.get("ops", []):
        o = func.ops[seq]
        if o["op"] == "LOAD":
            out = o.get("output")
            if out and out.get("vn"):
                load_outputs.add(out["vn"])

    stores: list[tuple[int, int]] = []
    for seq in blk.get("ops", []):
        o = func.ops[seq]
        if o["op"] != "STORE":
            continue
        inputs = o.get("inputs", [])
        if len(inputs) < 3:
            continue
        data_vn = input_vn(inputs[2])
        if data_vn is None:
            continue
        # Data from LOAD in same block = copy pattern.
        # Also accept CAST/COPY of a LOAD output.
        if data_vn in load_outputs:
            stores.append((seq, inputs[2].get("size", 1)))
            continue
        dop = func.def_op(data_vn)
        if dop and dop["op"] in ("CAST", "COPY", "INT_ZEXT", "INT_SEXT"):
            src = first_input_vn(dop)
            if src in load_outputs:
                stores.append((seq, inputs[2].get("size", 1)))
    return stores


def _is_inplace_copy(func, store_seqs):
    """True when STORE dest and LOAD source share the same pointer base."""
    if not store_seqs:
        return False
    store_op = func.ops[store_seqs[0]]
    inputs = store_op.get("inputs", [])
    if len(inputs) < 3:
        return False
    dest_vn = input_vn(inputs[1])
    data_vn = input_vn(inputs[2])
    if dest_vn is None or data_vn is None:
        return False
    dop = func.def_op(data_vn)
    if dop and dop["op"] in ("CAST", "COPY", "INT_ZEXT", "INT_SEXT"):
        data_vn = first_input_vn(dop)
    load_op = func.def_op(data_vn) if data_vn else None
    if load_op is None or load_op["op"] != "LOAD":
        return False
    load_inputs = load_op.get("inputs", [])
    load_addr = input_vn(load_inputs[1]) if len(load_inputs) >= 2 else None
    if load_addr is None:
        return False
    db, _ = resolve_pointer(func, dest_vn)
    lb, _ = resolve_pointer(func, load_addr)
    if db is None or db.startswith("None/") or db.startswith("LOAD@"):
        return False
    return db == lb


def _loop_counter(
    func: Func, header_id: int, body_id: int, dom: Dominators
) -> tuple[str | None, str | None, int | None, str | None] | None:
    """Identify the loop counter's initial-value varnode.

    Returns ``(initial_vn, cmp_opcode, cmp_const, bound_vn)`` or None.
    """
    hdr = func.blocks_by_id.get(header_id)
    if hdr is None:
        return None

    # The loop-condition CBRANCH lives in the header block. For self-loops
    # (header_id == body_id) the header already covers the body, so searching
    # the header block alone is sufficient in both cases.
    search_blocks = [header_id]
    cbranch_seq = None
    for bid in search_blocks:
        blk = func.blocks_by_id.get(bid, {})
        for seq in blk.get("ops", []):
            if func.ops[seq]["op"] == "CBRANCH":
                cbranch_seq = seq
                break
        if cbranch_seq is not None:
            break
    if cbranch_seq is None:
        return None

    # Trace CBRANCH condition to comparison op.
    cbr = func.ops[cbranch_seq]
    cond_vn = input_vn(cbr["inputs"][1]) if len(cbr["inputs"]) >= 2 else None
    if cond_vn is None:
        return None
    cond_op = func.def_op(cond_vn)
    if cond_op is None or cond_op["op"] not in ALL_COMPARE_OPS:
        return None

    cmp_opcode = cond_op["op"]
    cmp_inputs = cond_op.get("inputs", [])
    if len(cmp_inputs) < 2:
        return None

    # Try both comparison operands.  The loop counter's phi lives in the
    # header block and has a back-edge input (iterated value from inside the
    # loop body).  Ghidra places the counter on either side depending on arch.
    _COUNTER_THROUGH = TRANSPARENT_OPS | {"PTRADD", "INT_ADD", "INT_SUB"}
    for try_idx in (0, 1):
        other_idx = 1 - try_idx
        vn = input_vn(cmp_inputs[try_idx])
        if vn is None:
            continue
        r = walk_def_chain(func, vn, _COUNTER_THROUGH, target="MULTIEQUAL")
        if r is None:
            continue
        phi_op, _phi_vn = r
        if func.block_of_seq.get(phi_op["seq"]) != header_id:
            continue
        init, iterated = classify_phi_inputs(func, phi_op, header_id, dom)
        if iterated is None or init is None:
            continue
        bound_vn = input_vn(cmp_inputs[other_idx])
        cmp_const = input_const(cmp_inputs[other_idx])
        return (init, cmp_opcode, cmp_const, bound_vn)

    return None


def check_loop_sinks(
    func: Func,
    dom: Dominators | None = None,
    branches: list | None = None,
    sliced=None,
    struct_map=None,
    global_field_caps: dict | None = None,
    caller_ctx: dict | None = None,
) -> list:
    """Detect unbounded copy loops."""
    if dom is None:
        return []
    loops = _loop_info(func)
    if not loops:
        return []

    out: list = []
    seen_loops: set[tuple[int, int]] = set()

    for header_id, body_id in loops:
        if (header_id, body_id) in seen_loops:
            continue
        seen_loops.add((header_id, body_id))

        stores = _copy_stores_in_block(func, body_id)
        if not stores:
            continue

        counter_info = _loop_counter(func, header_id, body_id, dom)
        if counter_info is None:
            continue
        initial_vn, cmp_op, _cmp_const, bound_vn = counter_info
        if initial_vn is None:
            continue

        if not counter_is_variable(func, initial_vn):
            continue

        caller_bounded_max = None
        if caller_ctx:
            from ..analysis.callers import caller_arg_constants

            caller_consts = caller_arg_constants(func, initial_vn, caller_ctx)
            if caller_consts is not None:
                caller_bounded_max = max(caller_consts)

        per_iter = sum(sz for _, sz in stores)
        store_seqs = [s for s, _ in stores]
        store_sizes = [sz for _, sz in stores]
        store_addr = addr_int(func.ops[store_seqs[0]].get("addr", "0"))

        # Suppress variable-stride loops (struct array iteration, not memcpy).
        is_copy = dest_stride(func, store_seqs, store_sizes, header_id, dom)
        if is_copy is False:
            continue

        dest_vn = dest_initial_vn(func, header_id, store_seqs, dom)

        if _is_inplace_copy(func, store_seqs):
            continue

        if is_alloc_bounded(func, initial_vn, dest_vn):
            continue

        cap_detail = "loop copy destination"
        cap_source = "unknown"
        capacity = None
        cap_conf_name = "low"

        if dest_vn is not None:
            from ..analysis.capacity import recover_capacity
            from ..analysis.sinks import Sink

            dummy_sink = Sink(
                seq=store_seqs[0],
                callee="loop_copy",
                dest_vn=dest_vn,
                length_vn=initial_vn,
                length_size=8,
                op=None,
            )
            cap, cs, cc, cd = recover_capacity(
                func,
                dummy_sink,
                global_field_caps=global_field_caps,
                caller_ctx=caller_ctx,
            )
            if cap is not None:
                capacity = cap
                cap_source = cs or "unknown"
                cap_conf_name = cc.name if cc else "low"
                cap_detail = cd or cap_detail

        if capacity is None:
            cap_conf_name = "low"
            cap_detail = "loop copy destination (no capacity recovered)"

        if bound_vn is not None and _cmp_const is None and capacity is not None:
            ib, io = resolve_pointer(func, initial_vn)
            bb, bo = resolve_pointer(func, bound_vn)
            if ib and ib == bb and isinstance(io, int) and isinstance(bo, int):
                const_extent = abs(bo - io)
                if 0 < const_extent <= capacity:
                    continue

        # Z3-verify loop bound: proves unbounded, tight, or insufficient guard.
        z3_status = "not_applicable"
        z3_witness = None
        guard_const = None
        guard_msg = "no bounds check (loop copy)"
        unknown_cap = False
        counter_width = (func.varnode_size(initial_vn) or 8) * 8
        z3r = z3_check_loop_bound(
            func,
            initial_vn,
            header_id,
            dom,
            branches,
            sliced,
            capacity or 0,
            per_iter,
            counter_width,
            bound_vn=bound_vn,
        )
        if z3r == "tight":
            continue
        if z3r == "unbounded":
            z3_status = "sat"
            z3_witness = (capacity or 0) + 1
            guard_msg = "no bounds check (Z3-proven unbounded)"
        elif z3r == "unknown_capacity":
            # A dominating guard restricts the counter but the destination
            # capacity could not be recovered — can't prove it safe. Surface
            # as an unverified, low-confidence finding rather than drop it.
            unknown_cap = True
            guard_msg = "loop guard present; buffer capacity unknown (unverified)"
        elif isinstance(z3r, dict):
            z3_status = "sat"
            z3_witness = z3r["witness"]
            guard_const = z3r.get("guard_const")
            guard_msg = f"loop guard permits {z3r['max_len']} iterations"

        if capacity is None and shares_param(func, initial_vn, dest_vn):
            cap_conf_name = "low"

        det_conf = "high"
        if unknown_cap:
            # Unverified guard + unknown buffer: never high confidence.
            det_conf = "medium"
        if cap_source == "unknown" and per_iter <= 4:
            det_conf = "medium"
        if caller_bounded_max is not None:
            if capacity is not None and caller_bounded_max * per_iter <= capacity:
                continue
            det_conf = "medium"

        out.append(
            Candidate.from_func(
                func,
                sink_addr=store_addr,
                alloc_size=capacity or 0,
                alloc_hex=hex(capacity) if capacity else "0x0",
                guard_const=guard_const,
                guard_hex=hex(guard_const) if guard_const else None,
                alloc_call=cap_detail,
                guard_check=guard_msg,
                sink="loop_copy",
                cmp_op=cmp_op,
                signed=(cmp_op in ("INT_SLESS", "INT_SLESSEQUAL") if cmp_op else False),
                capacity_source=cap_source,
                capacity_confidence=cap_conf_name,
                detection_confidence=det_conf,
                guard_type="loop_copy",
                sink_type="loop_copy",
                z3_status=z3_status,
                z3_witness=z3_witness,
                loop_store_size=per_iter,
                loop_block=body_id,
            )
        )

    return out
