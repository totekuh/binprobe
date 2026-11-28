"""Store-extent overflow detection.

Finds overflows where aggregate constant-sized writes through a function
parameter exceed the guarantee of a dominating guard on a sibling size
parameter. Handles both constant-length copy CALLs (memcpy with a literal
size) and raw STORE ops through parameter pointers.

This is a function-level pass, not a per-sink checker: it runs once per
function from ``detect_in_func`` after the per-sink loop.
"""

import logging

from z3 import BitVec, Not, Optimize

from ..analysis.dataflow import SliceTooLarge, backward_slice
from ..analysis.pointers import resolve_pointer
from ..analysis.sinks import SINK_DEST, SINK_SPECS
from ..ir.cfg import Dominators
from ..ir.model import input_const, input_vn
from .solver import (
    _build_condition,
    compare_ops,
    plausible_guard,
)

log = logging.getLogger(__name__)

_MAX_OFFSET = 0x100000


def _find_param_varnodes(func):
    """Map each function-input highvar to its set of varnode ids.

    A function parameter is a register-kind varnode with no defining op
    (SSA input). Named params (``buf``, ``buflen``) and generic ones
    (``param_1``, ``param_2``) are both captured.
    """
    params = {}
    for vn_id, vinfo in func.varnodes.items():
        storage = vinfo.get("storage") or {}
        if storage.get("kind") != "register":
            continue
        if vn_id in func.defmap:
            continue
        hv = vinfo.get("highvar", "")
        if not hv or hv == "UNNAMED":
            continue
        params.setdefault(hv, set()).add(vn_id)
    return params


def _is_param_base(base, param_names):
    """Check if a resolve_pointer base_key belongs to a known parameter."""
    if base is None:
        return False
    name = base.split("/")[0]
    return name in param_names


def _collect_writes(func, param_names):
    """Collect constant-sized writes grouped by param-based destination.

    Returns ``{base_key: [(offset, size, seq), ...]}``.  Covers two shapes:
    (1) CALL to a known copy sink with a constant length argument, and
    (2) raw STORE ops whose dest traces to a function parameter.
    """
    writes = {}

    # Shape 1: constant-length copy CALLs.
    for call in func.calls:
        callee = call.get("callee", "")
        spec = SINK_SPECS.get(callee)
        if spec is None or isinstance(spec, dict):
            continue
        args = call.get("args", [])
        if spec >= len(args):
            continue
        length_const = input_const(args[spec])
        if length_const is None or length_const <= 0:
            continue
        dest_idx = SINK_DEST.get(callee, 0)
        if dest_idx >= len(args):
            continue
        dest_vn_id = input_vn(args[dest_idx])
        if dest_vn_id is None:
            continue
        base, offset = resolve_pointer(func, dest_vn_id)
        if not _is_param_base(base, param_names):
            continue
        if offset < 0 or offset > _MAX_OFFSET:
            continue
        writes.setdefault(base, []).append((offset, length_const, call["seq"]))

    # Shape 2: raw STORE ops.
    for o in func.ops:
        if o.get("op") != "STORE":
            continue
        inputs = o.get("inputs", [])
        if len(inputs) < 3:
            continue
        dest_vn_id = input_vn(inputs[1])
        if dest_vn_id is None:
            continue
        store_size = inputs[2].get("size", 0)
        if store_size <= 0:
            continue
        base, offset = resolve_pointer(func, dest_vn_id)
        if not _is_param_base(base, param_names):
            continue
        if offset < 0 or offset > _MAX_OFFSET:
            continue
        writes.setdefault(base, []).append((offset, store_size, o["seq"]))

    return writes


def _max_extent(write_list):
    """Max byte offset reached by any write in the list."""
    if not write_list:
        return 0
    return max(off + sz for off, sz, _ in write_list)


def _param_name(base_key):
    """Extract ``param_N`` from a base_key like ``param_1/RDI:8``."""
    return base_key.split("/")[0]


def _build_branches(func):
    """Extract CBRANCH info tuples from the function."""
    branches = []
    for o in func.ops:
        if o.get("op") != "CBRANCH":
            continue
        cbr_block = func.block_of_seq.get(o["seq"])
        if cbr_block is None:
            continue
        inputs = o.get("inputs", [])
        if len(inputs) < 2:
            continue
        cv = input_vn(inputs[1])
        if cv is None:
            continue
        succ = func.blocks_by_id.get(cbr_block, {}).get("succ", [])
        if len(succ) != 2:
            continue
        branches.append((cbr_block, succ[0], succ[1], cv))
    return branches


def _make_slice_cache(func):
    """Build a memoizing backward-slice function."""
    cache = {}

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        hit = cache.get(key)
        if hit is None:
            try:
                hit, _ = backward_slice(func, start)
            except SliceTooLarge:
                hit = set()
            cache[key] = hit
        return hit

    return sliced


def _find_guards(func, buf_base, param_vns, dom, branches, cmp_list, sliced, write_blocks):
    """Find dominating guards that reference a sibling size parameter.

    Returns a list of guard info dicts with keys: ``cmp_op``, ``len_idx``,
    ``cond_vn``, ``sink_on_true``, ``sibling_param``, ``width``.
    """
    buf_param = _param_name(buf_base)
    guards = []

    for cbr_block, false_block, true_block, cond_vn in branches:
        dominated = any(dom.dominates(cbr_block, wb) for wb in write_blocks)
        if not dominated:
            continue
        # Determine which edge the writes are on.
        writes_on_true = any(dom.dominates(true_block, wb) for wb in write_blocks)
        writes_on_false = any(dom.dominates(false_block, wb) for wb in write_blocks)
        if not writes_on_true and not writes_on_false:
            continue
        sink_on_true = writes_on_true

        cond_slice = sliced(cond_vn)

        for sib_name, sib_vns in param_vns.items():
            if sib_name == buf_param:
                continue
            if not (sib_vns & cond_slice):
                continue
            for cmp_op in cmp_list:
                from ..ir.model import op_output_vn

                if op_output_vn(cmp_op) not in cond_slice:
                    continue
                cmp_inputs = cmp_op.get("inputs", [])
                if len(cmp_inputs) < 2:
                    continue
                in0 = input_vn(cmp_inputs[0])
                in1 = input_vn(cmp_inputs[1])
                hit0 = bool(sliced([in0]) & sib_vns) if in0 else False
                hit1 = bool(sliced([in1]) & sib_vns) if in1 else False
                if hit0 == hit1:
                    continue
                li = 0 if hit0 else 1
                width = (cmp_inputs[li].get("size") or 4) * 8
                guards.append(
                    {
                        "cmp_op": cmp_op,
                        "len_idx": li,
                        "cond_vn": cond_vn,
                        "sink_on_true": sink_on_true,
                        "sibling_param": sib_name,
                        "width": width,
                    }
                )
    return guards


def _prove_overflow(func, guard, extent):
    """Z3 SAT check: guard passes AND buflen < extent.

    Returns ``(guard_min, gap)`` or ``None`` if no overflow.
    """
    cmp_op = guard["cmp_op"]
    li = guard["len_idx"]
    width = guard["width"]
    cond_vn = guard["cond_vn"]
    sink_on_true = guard["sink_on_true"]

    len_idx_map = {(cmp_op["seq"], li): True}
    buflen_bv = BitVec("buflen", width)
    cond_expr = _build_condition(func, cond_vn, 0, width, buflen_bv, len_idx_map, set())
    if cond_expr is None:
        return None

    branch_expr = cond_expr if sink_on_true else Not(cond_expr)
    opt = Optimize()
    opt.add(branch_expr)
    opt.minimize(buflen_bv)
    if opt.check().r != 1:  # not sat
        return None

    guard_min = opt.model()[buflen_bv].as_long()
    if guard_min < 1:
        return None
    if not plausible_guard(guard_min):
        return None
    if guard_min >= extent:
        return None

    return (guard_min, extent - guard_min)


def _build_candidate(func, guard, extent, guard_min, gap, write_list):
    """Build a candidate dict compatible with the existing pipeline."""
    cmp_op = guard["cmp_op"]
    opcode = cmp_op.get("op", "?")
    cmp_addr = cmp_op.get("addr", "0")
    max_seq = max(seq for _, _, seq in write_list)
    max_op = func.op(max_seq) if max_seq < len(func.ops) else {}

    return {
        "function": func.name,
        "alloc_size": guard_min,
        "alloc_hex": hex(guard_min),
        "guard_const": guard_min,
        "guard_hex": hex(guard_min),
        "gap": gap,
        "max_extent": extent,
        "alloc_line": int(cmp_addr, 16) if cmp_addr else 0,
        "guard_line": int(cmp_addr, 16) if cmp_addr else 0,
        "alloc_call": f"param guard {guard['sibling_param']} >= {guard_min}",
        "guard_check": (
            f"{opcode} guarantees {guard['sibling_param']} >= "
            f"{hex(guard_min)}, writes reach {hex(extent)}"
        ),
        "file": func.path,
        "func_addr_hex": hex(int(func.entry, 16)) if func.entry else "0x0",
        "sink": "store_extent",
        "sink_addr": int(max_op.get("addr", "0"), 16),
        "cmp_op": opcode,
        "signed": False,
        "inclusive": False,
        "width_bits": guard["width"],
        "capacity_source": "param_guard",
        "capacity_confidence": "high",
        "guard_type": "store_extent",
        "z3_status": "sat",
        "z3_witness": guard_min,
    }


def check_store_extent(func) -> list[dict]:
    """Detect store-extent overflows in ``func``.

    Returns a list of candidate dicts, or an empty list.
    """
    param_vns = _find_param_varnodes(func)
    if len(param_vns) < 2:
        return []

    writes_by_base = _collect_writes(func, set(param_vns.keys()))
    if not writes_by_base:
        return []

    dom = Dominators(func)
    cmp_list = compare_ops(func)
    if not cmp_list:
        return []
    branches = _build_branches(func)
    if not branches:
        return []
    sliced = _make_slice_cache(func)

    candidates = []
    for base_key, write_list in writes_by_base.items():
        extent = _max_extent(write_list)
        if extent <= 0:
            continue
        write_blocks = {func.block_of_seq.get(seq) for _, _, seq in write_list}
        write_blocks.discard(None)
        if not write_blocks:
            continue

        guards = _find_guards(
            func,
            base_key,
            param_vns,
            dom,
            branches,
            cmp_list,
            sliced,
            write_blocks,
        )
        best = None
        for g in guards:
            result = _prove_overflow(func, g, extent)
            if result is None:
                continue
            guard_min, gap = result
            if best is None or gap > best[1]:
                best = (guard_min, gap, g)

        if best is not None:
            guard_min, gap, g = best
            cand = _build_candidate(func, g, extent, guard_min, gap, write_list)
            candidates.append(cand)

    return candidates
