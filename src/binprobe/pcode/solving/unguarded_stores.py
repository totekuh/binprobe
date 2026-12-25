"""Unguarded inlined-copy detector (STORE-based).

Detects overflows where gcc has inlined ``memcpy`` into a cascade of STORE ops
with a runtime-variable copy length and no bounds check against the destination
capacity.  STORE-based counterpart of :class:`UnguardedCopyChecker`.

Capacity is measured against the **region the writes span** — the total struct/
allocation size from the lowest written offset.  A gcc-inlined copy touching
several fields of a genuinely large struct only fires when the write extent
exceeds the spanning capacity.  Falls back to a field-gap estimate (LOW).
"""

from __future__ import annotations

import logging

from ...confidence import Confidence
from ..analysis.allocs import alloc_const_size, alloc_size_vns, find_alloc_for_dest
from ..analysis.caller_types import caller_param_type
from ..analysis.dataflow import SliceTooLarge, backward_slice
from ..analysis.pointers import resolve_pointer
from ..analysis.struct_fields import (
    collect_field_offsets,
    struct_field_capacity,
    varnode_base_type,
)
from ..candidate import Candidate
from ..ir.cfg import Dominators
from ..ir.model import input_vn
from .helpers import (
    MAX_STORE_OFFSET,
    _root_vn,
    addr_int,
    build_branches,
    build_len_idx_map,
    determine_polarity,
    make_slice_cache,
)
from .param_guards import find_param_varnodes, has_cross_param_guard
from .solver import check_guard_overflow, compare_ops

log = logging.getLogger(__name__)

_MIN_STORES = 3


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
        if offset < 0 or offset > MAX_STORE_OFFSET:
            continue
        groups.setdefault(base, []).append((offset, store_size, op["seq"], dest_vn_id))
    return groups


def _is_pointer_vn(func, vn_id):
    """True when *vn_id* carries a pointer type annotation (``... *``)."""
    info = func.varnodes.get(vn_id) or {}
    t = info.get("type", "")
    return isinstance(t, str) and t.strip().endswith("*")


def _find_copy_length_vns(func, store_group, base_key):
    """Find LOAD-derived runtime copy lengths in STORE dest backward slices.

    A LOAD producing a *destination base pointer* (e.g. ``obj->buf``) is NOT a
    copy length though it appears in the dest slice.  Excluded by (1) a pointer
    type annotation, or (2) resolving to the group's own base at offset 0.
    """
    length_vns = set()
    for _, _, _seq, dest_vn in store_group:
        try:
            vns, _ = backward_slice(func, dest_vn)
        except SliceTooLarge:
            continue
        for vn_id in vns:
            def_op = func.def_op(vn_id)
            if def_op is None or def_op.get("op") != "LOAD":
                continue
            if _is_pointer_vn(func, vn_id):
                continue
            b, o = resolve_pointer(func, vn_id)
            if b == base_key and o == 0:
                # This LOAD *is* the destination base pointer, not a length.
                continue
            length_vns.add(vn_id)
    return length_vns


def _write_extent(store_group):
    """Maximum byte offset reached by stores in the group."""
    return max(off + sz for off, sz, _, _ in store_group)


def _resolve_struct_type(func, base_key, sample_vn, struct_map, caller_ctx):
    """Resolve the destination struct type name.

    Returns ``(type_name, trusted)``; *trusted* True for a type read from
    varnode/caller-arg annotations, False when inferred from the offset set.
    """
    if struct_map is None:
        return None, False
    if base_key:
        tn = varnode_base_type(func, base_key, struct_map)
        if tn is not None:
            return tn, True
    if caller_ctx is not None and sample_vn is not None:
        tn = caller_param_type(func, sample_vn, caller_ctx)
        if tn is not None:
            return tn, True
    if base_key:
        offs = {abs(o) for o in collect_field_offsets(func, base_key) if o != 0}
        tn, _ = struct_map.infer_type(offs)
        if tn is not None:
            return tn, False
    return None, False


def _alloc_capacity(func, store_group, length_vns, extent):
    """Capacity derived from an allocation the destination base traces to.

    Returns ``(safe, const_cap)``: *safe* True when the allocation provably
    covers every write (const size ≥ extent, or sized by the runtime copy
    length) → in bounds, no fire; *const_cap* int for a const allocation
    smaller than the extent (ground-truth capacity); ``(False, None)`` when no
    const allocation link is found.
    """
    if not store_group:
        return False, None
    _, _, _, sample_vn = store_group[0]
    best = None
    for call, _, _ in find_alloc_for_dest(func, sample_vn):
        callee = call.get("callee", "")
        args = call.get("args", [])
        const_sz = alloc_const_size(callee, args)
        if const_sz is not None:
            if const_sz >= extent:
                return True, None
            best = const_sz if best is None else min(best, const_sz)
        size_vns = alloc_size_vns(callee, args)
        if size_vns and (size_vns & length_vns):
            return True, None
    return False, best


def _field_gap_capacity(func, store_group, min_offset):
    """Field-gap fallback capacity (LOW confidence), or ``None``."""
    nonzero = sorted((t for t in store_group if t[0] > 0), key=lambda x: x[0])
    if not nonzero:
        return None
    for off, _sz, _seq, dvn in nonzero:
        covered_end = off
        for o2, s2, _, _ in nonzero:
            if o2 > covered_end:
                break
            covered_end = max(covered_end, o2 + s2)
        intra = {o for o, _, _, _ in nonzero if off < o < covered_end}
        cap, detail = struct_field_capacity(func, dvn, exclude_offsets=intra)
        if cap is not None:
            return cap, detail, Confidence.low
    return None


def _spanning_capacity(
    func, base_key, store_group, min_offset, struct_map, caller_ctx, length_vns
):
    """Capacity of the region the writes span, measured from *min_offset*.

    Precedence: (1) allocation ground truth (const size, or alloc covers →
    safe), (2) known struct TOTAL size from min_offset (trusted type → medium,
    inferred → low), (3) field-gap fallback (low).

    Returns ``(capacity, detail, confidence)`` or ``None``.  ``None`` means the
    writes are provably in bounds or no capacity could be established — both
    suppress the finding.
    """
    extent = _write_extent(store_group)

    safe, const_cap = _alloc_capacity(func, store_group, length_vns, extent)
    if safe:
        return None
    if const_cap is not None:
        return const_cap - min_offset, f"alloc size {const_cap}", Confidence.medium

    nonzero = [t for t in store_group if t[0] > 0]
    sample_vn = min(nonzero, key=lambda x: x[0])[3] if nonzero else store_group[0][3]
    type_name, trusted = _resolve_struct_type(func, base_key, sample_vn, struct_map, caller_ctx)
    if type_name is not None and struct_map is not None:
        ssize = struct_map.struct_size(type_name)
        if ssize is not None and ssize > min_offset:
            conf = Confidence.medium if trusted else Confidence.low
            detail = f"struct_map {type_name}[{ssize}] from {min_offset}"
            return ssize - min_offset, detail, conf

    return _field_gap_capacity(func, store_group, min_offset)


def _write_blocks(func, store_group):
    """Set of block ids containing writes in this group."""
    blocks = set()
    for _, _, seq, _ in store_group:
        blk = func.block_of_seq.get(seq)
        if blk is not None:
            blocks.add(blk)
    return blocks


def _overflow_write_blocks(func, store_group, length_vns):
    """Blocks of the overflow-relevant (runtime-variable) writes.

    Only stores whose dest slice carries a copy length can reach unbounded; a
    dominating guard need only constrain *those* writes, not every split store
    block.  Falls back to all write blocks if none are variable.
    """
    blocks = set()
    for _off, _sz, seq, dvn in store_group:
        try:
            vns, _ = backward_slice(func, dvn)
        except SliceTooLarge:
            continue
        if vns & length_vns:
            blk = func.block_of_seq.get(seq)
            if blk is not None:
                blocks.add(blk)
    return blocks or _write_blocks(func, store_group)


def _is_guarded(func, length_vns, overflow_blocks, dom, capacity, dispatch_vars=frozenset()):
    """``True`` (tight), dict (insufficient guard details), or ``False`` (none)."""
    branches = build_branches(func)
    cmp_list = compare_ops(func)
    insufficient = None
    for cbr_block, false_block, true_block, cond_vn in branches:
        if not all(dom.dominates(cbr_block, wb) for wb in overflow_blocks):
            continue
        stores_on_true = determine_polarity(dom, true_block, false_block, overflow_blocks)
        if stores_on_true is None:
            continue
        try:
            cond_slice, _ = backward_slice(func, cond_vn)
        except SliceTooLarge:
            continue
        if not (cond_slice & length_vns):
            continue
        lid = build_len_idx_map(cmp_list, cond_slice, length_vns)
        for (seq, li), _ in lid.items():
            cmp_op = func.ops[seq] if seq < len(func.ops) else None
            if cmp_op is None:
                continue
            if dispatch_vars:
                bound_vn = input_vn(cmp_op.get("inputs", [])[1 - li])
                if bound_vn and _root_vn(func, bound_vn) in dispatch_vars:
                    continue
            ins = cmp_op.get("inputs", [])
            width = ins[li].get("size", 8) * 8 if li < len(ins) else 64
            result = check_guard_overflow(
                func,
                cmp_op,
                li,
                cond_vn,
                stores_on_true,
                capacity,
                width,
                {(seq, li): True},
            )
            if result is None:
                return True
            if isinstance(result, dict) and insufficient is None:
                insufficient = result
    return insufficient if insufficient is not None else False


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


def check_unguarded_stores(
    func,
    struct_map=None,
    global_field_caps=None,
    caller_ctx=None,
    dom=None,
    dispatch_vars=frozenset(),
) -> list:
    """Detect unguarded inlined copies (STORE-based, no CALL sink).

    Returns a list of candidate dicts, or empty list.
    ``dom`` is an optional precomputed :class:`Dominators` (e.g. noreturn-aware).
    """
    groups = _collect_store_groups(func)
    if not groups:
        return []

    candidates = []

    for base_key, store_group in groups.items():
        if len(store_group) < _MIN_STORES:
            continue

        length_vns = _find_copy_length_vns(func, store_group, base_key)
        if not length_vns:
            continue

        min_offset = min(off for off, _, _, _ in store_group)
        cap_result = _spanning_capacity(
            func, base_key, store_group, min_offset, struct_map, caller_ctx, length_vns
        )
        if cap_result is None:
            continue
        capacity, cap_detail, cap_conf = cap_result

        reach = _write_extent(store_group) - min_offset
        if reach <= capacity:
            continue

        if dom is None:
            log.warning("dom not provided, noreturn blocks not modeled")
            dom = Dominators(func)

        overflow_blocks = _overflow_write_blocks(func, store_group, length_vns)
        guard_result = _is_guarded(func, length_vns, overflow_blocks, dom, capacity, dispatch_vars)
        if guard_result is True:
            continue

        first_seq = min(s for _, _, s, _ in store_group)
        first_op = func.ops[first_seq] if first_seq < len(func.ops) else {}

        sa = addr_int(first_op.get("addr"))
        seen_guard = isinstance(guard_result, dict)
        g_const = guard_result.get("guard_const") if seen_guard else None
        cand = Candidate.from_func(
            func,
            sink_addr=sa,
            alloc_size=capacity,
            alloc_hex=hex(capacity),
            alloc_line=sa,
            alloc_call=cap_detail,
            guard_check="bounds check exists but admits overflow (inlined copy)"
            if seen_guard
            else "no bounds check (inlined copy)",
            sink="inlined_memcpy",
            capacity_source="struct",
            capacity_confidence=cap_conf.value,
            guard_type="insufficient" if seen_guard else "none",
            guard_const=g_const,
            guard_hex=hex(g_const) if g_const is not None else None,
            sink_type="store_group",
        )

        wb = _write_blocks(func, store_group)
        if _is_param_guarded(func, base_key, store_group, wb, dom):
            cand.param_guarded = True
            cand.capacity_confidence = Confidence.low.value

        candidates.append(cand)

    return candidates
