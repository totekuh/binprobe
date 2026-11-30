"""Unguarded inlined-copy detector (STORE-based).

Detects overflows where gcc has inlined ``memcpy`` into a cascade of STORE ops
with a runtime-variable copy length and no bounds check against the destination
capacity.  This is the STORE-based counterpart of :class:`UnguardedCopyChecker`
(which handles CALL-based sinks).

Runs as a function-level pass from ``detect_in_func`` alongside
``check_store_extent``.  No Z3 needed — the check is a set-intersection on
backward slices (same approach as the CALL-based unguarded checker).
"""

from __future__ import annotations

import logging

from ..analysis.allocs import _is_allocator, alloc_const_size, alloc_size_vns
from ..analysis.caller_types import _parse_struct_type, caller_param_type
from ..analysis.dataflow import SliceTooLarge, backward_slice
from ..analysis.pointers import resolve_pointer
from ..analysis.struct_fields import struct_field_capacity
from ..ir.cfg import Dominators
from ..ir.model import input_const, input_vn, op_output_vn
from .helpers import build_branches, make_slice_cache
from .param_guards import find_param_varnodes, has_cross_param_guard
from .solver import compare_ops


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


log = logging.getLogger(__name__)

_MAX_OFFSET = 0x100000
_MIN_STORES = 3
_GUARD_MIN = 16


def _collect_store_groups(func):
    """Group STORE ops by resolved pointer base.

    Returns ``{base_key: [(offset, size, seq, dest_vn), ...]}``.
    No base-type filter — accepts param, LOAD@, CALL@ bases.
    """
    groups = {}
    for op in func.ops:
        if op.get("op") != "STORE":
            continue
        inputs = op.get("inputs", [])
        if len(inputs) < 3:
            continue
        dest_vn_id = input_vn(inputs[1])
        if dest_vn_id is None:
            continue
        store_size = inputs[2].get("size", 0)
        if store_size <= 0:
            continue
        base, offset = resolve_pointer(func, dest_vn_id)
        if base is None:
            continue
        if not (0 <= abs(offset) <= _MAX_OFFSET):
            continue
        groups.setdefault(base, []).append((abs(offset), store_size, op["seq"], dest_vn_id))
    return groups


def _find_copy_length_vns(func, store_group):
    """Find LOAD-derived varnodes in STORE dest backward slices.

    These are the runtime-variable copy lengths driving the inlined memcpy's
    variable-offset writes.  Returns a set of varnode ids, or empty.
    """
    length_vns = set()
    for _, _, _seq, dest_vn in store_group:
        try:
            vns, _ = backward_slice(func, dest_vn)
        except SliceTooLarge:
            continue
        for vn_id in vns:
            def_op = func.def_op(vn_id)
            if def_op is not None and def_op.get("op") == "LOAD":
                length_vns.add(vn_id)
    return length_vns


def _base_type_name(func, store_group):
    """Extract struct type from base pointer's varnode type annotation.

    Returns the struct name (e.g. ``"dhcp6_sm_params"``) or ``None``.
    """
    _, _, _, sample_vn = store_group[0]
    base_key, _ = resolve_pointer(func, sample_vn)
    if not base_key:
        return None
    base_vn_id = base_key.split("/")[0] if "/" in base_key else base_key
    vn_info = func.varnodes.get(base_vn_id)
    if vn_info is None:
        for info in func.varnodes.values():
            if info.get("highvar") == base_vn_id:
                vn_info = info
                break
    if vn_info is None:
        return None
    return _parse_struct_type(vn_info.get("type", ""))


def _recover_capacity(func, store_group, struct_map, global_field_caps, caller_ctx=None):
    """Recover destination capacity for a STORE group.

    Tries varnode type annotation first (direct struct name), then caller-site
    ``arg_types`` (schema v9), then offset-based type inference, then
    struct_field_gap.
    Returns ``(capacity, detail)`` or ``(None, None)``.
    """
    nonzero = [(off, sz, seq, dvn) for off, sz, seq, dvn in store_group if off > 0]
    if not nonzero:
        return None, None

    base_key = None
    all_offsets = set()
    type_name = None

    if struct_map is not None:
        type_name = _base_type_name(func, nonzero)
        if type_name is None and caller_ctx is not None:
            _, _, _, sample_vn = nonzero[0]
            type_name = caller_param_type(func, sample_vn, caller_ctx)
        if type_name is None:
            _, _, _, sample_vn = nonzero[0]
            base_key, _ = resolve_pointer(func, sample_vn)
            if base_key:
                _OFFSET_OPS = {"INT_ADD", "PTRADD", "PTRSUB", "INT_SUB"}
                for o in func.ops:
                    if o.get("op") not in _OFFSET_OPS:
                        continue
                    out_vn = (o.get("output") or {}).get("vn")
                    if out_vn is None:
                        continue
                    ob, oo = resolve_pointer(func, out_vn)
                    if ob == base_key and oo != 0:
                        all_offsets.add(abs(oo))
                type_name, _ = struct_map.infer_type(all_offsets)

    for off, _, _, dvn in sorted(nonzero, key=lambda x: x[0]):
        if type_name:
            cap, detail = struct_map.field_capacity(type_name, off)
            if cap is not None:
                return cap, detail
        cap, detail = struct_field_capacity(func, dvn)
        if cap is not None:
            return cap, detail

    return None, None


def _write_blocks(func, store_group):
    """Set of block ids containing writes in this group."""
    blocks = set()
    for _, _, seq, _ in store_group:
        blk = func.block_of_seq.get(seq)
        if blk is not None:
            blocks.add(blk)
    return blocks


def _is_guarded(func, length_vns, write_blocks, dom):
    """True if any dominating CBRANCH constrains the copy length.

    A branch is a real guard only if its condition backward-slice intersects
    the length varnodes AND the branch's compare has a constant >= GUARD_MIN.
    gcc size-dispatch branches compare against 1/2/4/8 — below GUARD_MIN.
    """
    for op in func.ops:
        if op.get("op") != "CBRANCH":
            continue
        cbr_block = func.block_of_seq.get(op["seq"])
        if cbr_block is None:
            continue
        if not all(dom.dominates(cbr_block, wb) for wb in write_blocks):
            continue
        inputs = op.get("inputs", [])
        if len(inputs) < 2:
            continue
        cond_vn = input_vn(inputs[1])
        if cond_vn is None:
            continue
        try:
            cond_slice, _ = backward_slice(func, cond_vn)
        except SliceTooLarge:
            continue
        if not (cond_slice & length_vns):
            continue
        for vn_id in cond_slice:
            cmp_op = func.def_op(vn_id)
            if cmp_op is None:
                continue
            cmp_code = cmp_op.get("op", "")
            if not cmp_code.startswith("INT_") or "LESS" not in cmp_code:
                continue
            cmp_inputs = cmp_op.get("inputs", [])
            for inp in cmp_inputs:
                c = input_const(inp)
                if c is not None and c >= _GUARD_MIN:
                    return True
    return False


def _write_extent(store_group):
    """Maximum byte offset reached by stores in the group."""
    return max(off + sz for off, sz, _, _ in store_group)


def _is_param_guarded(func, base_key, store_group, write_blocks, dom):
    """True if a sibling function parameter has a dominating guard."""
    param_vns = find_param_varnodes(func)
    if len(param_vns) < 2:
        return False
    branches = build_branches(func)
    if not branches:
        return False
    cmp_list = compare_ops(func)
    if not cmp_list:
        return False
    sliced = make_slice_cache(func)
    return has_cross_param_guard(
        func,
        base_key,
        write_blocks,
        store_group,
        param_vns,
        dom,
        branches,
        sliced,
        cmp_list,
    )


def _is_alloc_bounded(func, store_group, length_vns):
    """True when the STORE group's base traces to a matching allocation.

    Pattern: ``ptr = malloc(n);`` then gcc-inlined ``memcpy(ptr, src, n)`` as
    a cascade of STORE ops.  The allocation IS the bound -- the inlined copy
    can never overflow its own buffer.

    Checks both constant-size allocs (size >= write extent) and variable-size
    allocs (alloc size-arg varnodes overlap with the LOAD-derived length
    varnodes that drive the STORE offsets).
    """
    if not store_group:
        return False
    _, _, _, sample_vn = store_group[0]
    try:
        base_slice, _ = backward_slice(func, sample_vn)
    except SliceTooLarge:
        return False

    extent = _write_extent(store_group)

    for call in func.calls:
        callee = call.get("callee") or ""
        if not _is_allocator(callee):
            continue
        ret_vn = op_output_vn(func.op(call["seq"]))
        if ret_vn is None or ret_vn not in base_slice:
            continue
        # Dest traces to this allocator's return.
        args = call.get("args", [])
        # Constant-size alloc covers the write extent?
        const_sz = alloc_const_size(callee, args)
        if const_sz is not None and const_sz >= extent:
            return True
        # Variable-size alloc: size-arg varnodes overlap with length varnodes?
        size_vns = alloc_size_vns(callee, args)
        if size_vns and (size_vns & length_vns):
            return True
    return False


def check_unguarded_stores(
    func,
    struct_map=None,
    global_field_caps=None,
    caller_ctx=None,
    dom=None,
) -> list[dict]:
    """Detect unguarded inlined copies (STORE-based, no CALL sink).

    Returns a list of candidate dicts, or empty list.
    ``dom`` is an optional precomputed :class:`Dominators` (e.g. noreturn-aware).
    """
    groups = _collect_store_groups(func)
    if not groups:
        return []

    candidates = []

    for _base_key, store_group in groups.items():
        if len(store_group) < _MIN_STORES:
            continue

        length_vns = _find_copy_length_vns(func, store_group)
        if not length_vns:
            continue

        capacity, cap_detail = _recover_capacity(
            func,
            store_group,
            struct_map,
            global_field_caps,
            caller_ctx=caller_ctx,
        )
        if capacity is None:
            continue

        if dom is None:
            log.warning("dom not provided, noreturn blocks not modeled")
            dom = Dominators(func)

        wb = _write_blocks(func, store_group)
        if _is_guarded(func, length_vns, wb, dom):
            continue

        first_seq = min(s for _, _, s, _ in store_group)
        first_op = func.ops[first_seq] if first_seq < len(func.ops) else {}

        cand = {
            "function": func.name,
            "alloc_size": capacity,
            "alloc_hex": hex(capacity),
            "guard_const": None,
            "guard_hex": None,
            "gap": None,
            "alloc_line": _addr_int(first_op.get("addr")),
            "guard_line": None,
            "alloc_call": cap_detail,
            "guard_check": "no bounds check (inlined copy)",
            "file": func.path,
            "func_addr_hex": hex(_addr_int(func.entry)),
            "sink": "inlined_memcpy",
            "sink_addr": _addr_int(first_op.get("addr")),
            "cmp_op": None,
            "signed": False,
            "inclusive": False,
            "width_bits": 64,
            "capacity_source": "struct",
            "capacity_confidence": "medium",
            "guard_type": "none",
            "sink_type": "store_group",
            "z3_status": "not_applicable",
            "z3_witness": None,
        }

        if _is_param_guarded(func, _base_key, store_group, wb, dom):
            cand["param_guarded"] = True
            cand["capacity_confidence"] = "low"

        if _is_alloc_bounded(func, store_group, length_vns):
            cand["alloc_bounded"] = True
            cand["capacity_confidence"] = "low"

        candidates.append(cand)

    return candidates
