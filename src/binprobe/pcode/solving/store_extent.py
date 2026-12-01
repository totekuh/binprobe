"""Store-extent overflow: constant-sized writes through a param exceed the
sibling size-param guard.
"""

import logging

from z3 import BitVec, Not, Optimize

from ..analysis.pointers import resolve_pointer
from ..analysis.sinks import SINK_DEST, SINK_SPECS
from ..analysis.struct_fields import (
    field_gap_at_offset,
    varnode_base_type,
    varnode_struct_capacity,
)
from ..ir.cfg import Dominators
from ..ir.model import input_const, input_vn, op_output_vn
from .bounds import bound_operand_const
from .helpers import build_branches, make_slice_cache
from .param_guards import find_param_varnodes, guard_reaches_writes
from .solver import (
    _build_condition,
    compare_ops,
    plausible_guard,
)

log = logging.getLogger(__name__)

_MAX_OFFSET = 0x100000
_GUARD_EXTENT_RATIO = 16
_MIN_WRITE_GROUPS = 3

_LUT_GUARD_MIN = 128
_LUT_GUARD_MAX = 256
_LUT_EXTENT_MAX = 16


def _is_lut_pattern(bound_const: int | None, extent: int) -> bool:
    if bound_const is None:
        return False
    return (
        _LUT_GUARD_MIN <= bound_const <= _LUT_GUARD_MAX
        and 1 <= extent <= _LUT_EXTENT_MAX
        and extent < bound_const
    )


def _is_param_base(base, param_names):
    """Check if a resolve_pointer base_key belongs to a known parameter."""
    if base is None:
        return False
    name = base.split("/")[0]
    return name in param_names


def _collect_writes(func, param_names):
    """Collect constant-sized writes grouped by param-based destination."""
    writes: dict[str, list] = {}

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
        writes.setdefault(base, []).append((offset, length_const, call["seq"], "call", dest_vn_id))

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
        writes.setdefault(base, []).append((offset, store_size, o["seq"], "store", dest_vn_id))

    return writes


def _max_extent(write_list):
    if not write_list:
        return 0
    return max(off + sz for off, sz, *_ in write_list)


def _param_name(base_key):
    """Extract ``param_N`` from a base_key like ``param_1/RDI:8``."""
    return base_key.split("/")[0]


def _struct_contains_extent(struct_map, write_list, extent, func=None, base_key=None):
    """Check if writes fall within a known struct's bounds."""
    if struct_map is None:
        return None, None
    tname = varnode_base_type(func, base_key, struct_map) if func and base_key else None
    if tname is None:
        tname, _ = struct_map.infer_type({off for off, *_ in write_list})
    if tname is None:
        return None, None
    ssz = struct_map.struct_size(tname)
    if ssz is None or extent > ssz:
        return None, None
    for off, sz, *rest in write_list:
        kind = rest[1] if len(rest) >= 2 else "store"
        if kind != "call":
            continue
        cap, _ = struct_map.field_capacity(tname, off)
        if cap is not None and sz > cap:
            return None, None
    return tname, ssz


def _find_guards(func, buf_base, param_vns, dom, branches, cmp_list, sliced, write_blocks):
    """Find dominating guards that reference a sibling size parameter."""
    buf_param = _param_name(buf_base)
    guards = []

    for cbr_block, false_block, true_block, cond_vn in branches:
        dominated = any(dom.dominates(cbr_block, wb) for wb in write_blocks)
        if not dominated:
            continue
        writes_on_true = any(dom.dominates(true_block, wb) for wb in write_blocks)
        writes_on_false = any(dom.dominates(false_block, wb) for wb in write_blocks)
        if not writes_on_true and not writes_on_false:
            continue
        sink_on_true = writes_on_true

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
                in0 = input_vn(cmp_inputs[0])
                in1 = input_vn(cmp_inputs[1])
                in0_slice = sliced([in0]) if in0 else None
                in1_slice = sliced([in1]) if in1 else None
                hit0 = bool(in0_slice & sib_vns) if in0_slice is not None else False
                hit1 = bool(in1_slice & sib_vns) if in1_slice is not None else False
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
    """Z3 SAT check: guard passes AND buflen < extent."""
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
    if opt.check().r != 1:
        return None

    guard_min = opt.model()[buflen_bv].as_long()
    if guard_min >= 1:
        if not plausible_guard(guard_min):
            return None
        if guard_min >= extent:
            return None
        return (guard_min, extent - guard_min)

    # --- Ceiling path: minimize gave 0, try maximize --------------------------
    # For ceiling guards (e.g. n <= 128), minimize yields 0 (the smallest n
    # satisfying the constraint).  The guard's value is the *maximum* buffer
    # size it guarantees, so maximize reveals the ceiling.
    opt2 = Optimize()
    opt2.add(branch_expr)
    opt2.maximize(buflen_bv)
    if opt2.check().r != 1:
        return None
    guard_max = opt2.model()[buflen_bv].as_long()
    if guard_max < 1:
        return None
    if not plausible_guard(guard_max):
        return None
    if guard_max >= extent:
        return None
    return (guard_max, extent - guard_max)


def _build_candidate(
    func,
    guard,
    extent,
    guard_min,
    gap,
    write_list,
    *,
    lut_pattern=False,
    capacity_source="param_guard",
):
    """Build a candidate dict compatible with the existing pipeline."""
    cmp_op = guard["cmp_op"]
    opcode = cmp_op.get("op", "?")
    cmp_addr = cmp_op.get("addr", "0")
    max_seq = max(seq for _, _, seq, *_ in write_list)
    max_op = func.op(max_seq) if max_seq < len(func.ops) else {}
    has_call = any(len(w) >= 4 and w[3] == "call" for w in write_list)
    sink_type = "copy_call" if has_call else "store_group"

    cand = {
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
        "capacity_source": capacity_source,
        "capacity_confidence": "high",
        "guard_type": "store_extent",
        "sink_type": sink_type,
        "z3_status": "sat",
        "z3_witness": guard_min,
    }
    if lut_pattern:
        cand["lut_pattern"] = True
        cand["capacity_confidence"] = "low"
    return cand


def check_store_extent(func, dom=None, struct_map=None) -> list[dict]:
    """Detect store-extent overflows in *func*."""
    param_vns = find_param_varnodes(func)
    if len(param_vns) < 2:
        return []

    param_name_set = set(param_vns.keys())
    writes_by_base = _collect_writes(func, param_name_set)
    if not writes_by_base:
        return []

    if dom is None:
        log.warning("dom not provided, noreturn blocks not modeled")
        dom = Dominators(func)
    cmp_list = compare_ops(func)
    if not cmp_list:
        return []
    branches = build_branches(func)
    if not branches:
        return []
    sliced = make_slice_cache(func)

    candidates = []
    for base_key, write_list in writes_by_base.items():
        extent = _max_extent(write_list)
        if extent <= 0:
            continue

        sname, ssize = _struct_contains_extent(struct_map, write_list, extent, func, base_key)
        if sname is not None:
            log.debug(
                "%s: writes within struct %s (%d bytes), suppressed",
                func.name,
                sname,
                ssize,
            )
            continue

        write_blocks = {func.block_of_seq.get(seq) for _, _, seq, *_ in write_list}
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
        has_copy = any(len(w) >= 4 and w[3] == "call" for w in write_list)
        write_groups = len({off // 4 for off, *_ in write_list})
        best = None
        for g in guards:
            if not has_copy and write_groups < _MIN_WRITE_GROUPS:
                if not guard_reaches_writes(sliced, param_vns[g["sibling_param"]], write_list):
                    continue
            result = _prove_overflow(func, g, extent)
            if result is None:
                continue
            guard_min, gap = result
            if len(param_vns) >= 3 and has_copy:
                if extent > guard_min * _GUARD_EXTENT_RATIO:
                    continue
            if best is None or gap > best[1]:
                best = (guard_min, gap, g)

        if best is not None:
            guard_min, gap, g = best
            bound_idx = 1 - g["len_idx"]
            bc = bound_operand_const(func, g["cmp_op"], bound_idx)
            lut = _is_lut_pattern(bc, extent)
            if lut:
                log.debug("%s: LUT pattern (bound=%s, extent=%d)", func.name, bc, extent)
            alloc_size = guard_min
            cap_source = "param_guard"
            min_off = min(off for off, *_ in write_list)
            max_off = max(off for off, *_ in write_list)
            field_cap = field_gap_at_offset(func, base_key, min_off)
            if field_cap is not None and field_cap > guard_min and field_cap < extent:
                alloc_size = field_cap
                cap_source = "struct_field"
                gap = extent - alloc_size
            if alloc_size == guard_min and struct_map is not None:
                sm_cap, _det = varnode_struct_capacity(func, base_key, min_off, struct_map)
                if sm_cap is not None and sm_cap > guard_min and sm_cap < extent:
                    alloc_size, cap_source = sm_cap, "struct_map"
                    gap = extent - alloc_size
            if struct_map is not None and max_off > alloc_size:
                tname = varnode_base_type(func, base_key, struct_map)
                if tname is None:
                    tname, _ = struct_map.infer_type({off for off, *_ in write_list})
                ssz = struct_map.struct_size(tname) if tname else None
                if ssz is not None and max_off > ssz:
                    alloc_size, cap_source, gap = ssz, "struct_map", extent - ssz
            cand = _build_candidate(
                func,
                g,
                extent,
                alloc_size,
                gap,
                write_list,
                lut_pattern=lut,
                capacity_source=cap_source,
            )
            candidates.append(cand)

    return candidates
