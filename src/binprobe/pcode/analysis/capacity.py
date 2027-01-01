"""Capacity recovery: how many bytes the destination buffer actually holds.

Links a sink's destination buffer to the allocation that backs it, and reports
``(capacity, source, confidence, detail)``. Confidence is ``high`` only when the
buffer is genuinely linked to an allocation (direct return, out-param write, or a
shared struct field); otherwise it falls back to the single / smallest allocation
or a stack extent at ``low`` confidence.

Sources, no driver-specific knowledge:

1. **Direct** — the destination derives (def-use) from an allocation's return.
2. **Out-param** — an allocator that returns its buffer through a pointer
   argument; Ghidra models the write as an ``INDIRECT`` carrying the call addr.
3. **Field-matched** — the allocation is stored into a struct field the
   destination is loaded from (order-independent).
4. **Unlinked / stack** — low-confidence fallbacks.
"""

import logging
from collections import deque

from ...confidence import Confidence
from ..ir.model import input_vn, op_output_vn
from .alloc_map import pick_field_cap
from .allocs import find_allocations
from .callers import caller_param_capacity
from .dataflow import TRANSPARENT_OPS, SliceTooLarge, backward_slice
from .param_capacity import param_bound_capacity
from .pointers import dest_fields, resolve_pointer
from .stack_capacity import is_stack_dest as _is_stack_dest
from .stack_capacity import stack_capacity as _stack_capacity
from .stack_capacity import stack_local_capacity as _stack_local_capacity
from .struct_fields import struct_field_capacity

log = logging.getLogger(__name__)

_MAX_DEREF_WALK = 8


def _arch_pointer_width(func):
    """Pointer width in bytes from the func's arch string (e.g. 4 for MIPS:32)."""
    for part in func.arch.split(":"):
        if part.isdigit():
            return int(part) // 8
    return 4  # conservative default


def dest_crosses_load(func, dest_vn):
    """True if the dest varnode's def chain crosses a LOAD (pointer deref).

    A LOAD means the write target is ``*ptr`` (the buffer the pointer points
    to), not the pointer slot itself. Used to detect pointer-slot capacity FPs
    where the capacity recovery matched the pointer variable's size instead of
    the pointed-to buffer.
    """
    cur = dest_vn
    seen: set[str] = set()
    for _ in range(_MAX_DEREF_WALK):
        if cur is None or cur in seen:
            return False
        seen.add(cur)
        dop = func.def_op(cur)
        if dop is None:
            return False
        oc = dop.get("op")
        if oc == "LOAD":
            return True
        ins = dop.get("inputs", [])
        if oc in TRANSPARENT_OPS or oc in ("PTRADD", "PTRSUB", "INT_ADD", "INT_SUB"):
            cur = input_vn(ins[0]) if ins else None
            continue
        return False
    return False


def _base_type_from_key(func, base_key):
    """Struct type name from a base_key's varnode type annotation.

    base_key format is ``"highvar/storage_desc"`` (e.g. ``"param_1/a0:4"``).
    The varnode id is the part before ``:`` in the storage description.
    """
    if not base_key or "/" not in base_key:
        return None
    storage_desc = base_key.split("/", 1)[1]
    vn_id = storage_desc.split(":")[0] if ":" in storage_desc else storage_desc
    vn_info = func.varnodes.get(vn_id)
    if vn_info is None:
        return None
    vn_type = vn_info.get("type", "")
    if not vn_type or vn_type == "undefined" or "*" not in vn_type:
        return None
    return vn_type.replace("*", "").strip()


def _alloc_return_vn(func, alloc_seq):
    """Varnode holding the allocation's returned pointer, or None."""
    return op_output_vn(func.op(alloc_seq))


def allocation_fields(func, allocs=None):
    """Map ``(base_key, offset)`` -> allocation size for stored allocations.

    For each constant-sized allocation, find a ``STORE`` whose value derives from
    the allocation's returned pointer, and resolve the store's address to a field.
    ``allocs`` may be passed in to avoid recomputing :func:`find_allocations`.

    When two allocations of different sizes are stored to the *same* field the
    link is ambiguous. Rather than silently keeping whichever was discovered
    first (order-dependent), collect every size per field and resolve to the
    LARGEST — the conservative capacity (consistent with the cross-field
    ambiguity branch in :func:`recover_capacity`), and order-independent.
    """
    sizes_by_field: dict = {}
    if allocs is None:
        allocs = find_allocations(func)
    if not allocs:
        return {}

    stores = [o for o in func.ops if o.get("op") == "STORE"]
    for a in allocs:
        ret = _alloc_return_vn(func, a["seq"])
        if ret is None:
            continue
        for store in stores:
            inputs = store.get("inputs", [])
            if len(inputs) < 3:
                continue
            value_vn = input_vn(inputs[2])
            if value_vn is None:
                continue
            try:
                reached, _ = backward_slice(func, value_vn)
            except SliceTooLarge:
                continue
            if ret in reached:
                field = resolve_pointer(func, input_vn(inputs[1]))
                if field[0] is not None:
                    sizes_by_field.setdefault(field, set()).add(a["size"])
                break
    return {field: max(sizes) for field, sizes in sizes_by_field.items()}


def _outparam_capacity(func, allocs, dest_slice):
    """Size of an out-param allocation whose buffer reaches ``dest_slice``.

    An allocator that returns its buffer through a pointer argument
    (``os_alloc_mem(&ptr, size)``, ``posix_memalign(&ptr, align, size)``) is
    modelled by Ghidra as an ``INDIRECT`` op carrying the allocating call's
    address. If such an INDIRECT's output is in the destination's backward slice,
    that allocation fills the sink buffer. Gated on the INDIRECT alone, not on
    whether the call also returns a status (``posix_memalign`` returns an int yet
    still delivers its buffer through the pointer argument). Returns the smallest
    matched size (conservative), or None.
    """
    by_addr = {a["addr"]: a["size"] for a in allocs if a["addr"] is not None}
    if not by_addr:
        return None
    best = None
    for op in func.ops:
        if op.get("op") != "INDIRECT" or op_output_vn(op) not in dest_slice:
            continue
        size = by_addr.get(op.get("addr"))
        if size is not None and (best is None or size < best):
            best = size
    return best


def _drop_suspect_unknown(func, sink, allocs):
    """Remove unknown-wrapper allocs whose constant size is untrustworthy.

    The copied length derives from one of the wrapper's VARIABLE arguments, which
    means that variable is the real buffer size and the lone constant is a flag
    (``p = acme(n, GFP); memcpy(p, src, n)``). Known allocators and wrappers with
    only constant args are unaffected. Applied before every tier so the flag can
    never surface as a capacity, not even as a low-confidence fallback.
    """
    if sink.length_vn is None:
        return allocs
    if not any(a["unknown"] and a["var_arg_vns"] for a in allocs):
        return allocs
    try:
        len_slice, _ = backward_slice(func, sink.length_vn, opaque={"LOAD"})
    except SliceTooLarge:
        return allocs
    return [
        a
        for a in allocs
        if not (
            a["unknown"] and a["var_arg_vns"] and any(v in len_slice for v in a["var_arg_vns"])
        )
    ]


def _alloc_reachable(callgraph, func_addr, alloc_addr, max_hops=5):
    """BFS up caller chain: True if alloc_addr is an ancestor of func_addr."""
    q = deque([(func_addr, 0)])
    seen = {func_addr}
    while q:
        addr, depth = q.popleft()
        if depth > max_hops:
            continue
        for caller in callgraph.get(addr, []):
            if caller == alloc_addr:
                return True
            if caller not in seen:
                seen.add(caller)
                q.append((caller, depth + 1))
    return False


def recover_capacity(func, sink, allocs=None, global_field_caps=None, caller_ctx=None):
    """Capacity for a specific ``sink``: ``(capacity, source, confidence, detail)``.

    High confidence when dest is linked to its alloc. Multiple disagreeing
    links: largest at low confidence. Dest offset from alloc base is subtracted.
    """
    if allocs is None:
        allocs = find_allocations(func)
    allocs = _drop_suspect_unknown(func, sink, allocs)

    # 1. Direct: the destination buffer derives from an allocation's return value
    #    (``p = alloc(n); memcpy(p, ...)``) — the strongest link.
    if allocs and sink.dest_vn is not None:
        try:
            dest_slice, _ = backward_slice(func, sink.dest_vn, opaque={"LOAD"})
        except SliceTooLarge:
            dest_slice = set()
        linked = []
        for a in allocs:
            ret = _alloc_return_vn(func, a["seq"])
            if ret is not None and ret in dest_slice:
                linked.append(a)
        if linked:
            _, dest_off = resolve_pointer(func, sink.dest_vn)
            if dest_off < 0:
                dest_off = 0
            sizes = {a["size"] for a in linked}
            if len(sizes) == 1:
                a = linked[0]
                size = a["size"] - dest_off
                if size <= 0:
                    linked = []
                else:
                    tag = f" +{dest_off}" if dest_off else ""
                    detail = f"{a['callee']}({a['size']}) [direct{tag}]"
                    return size, "heap", Confidence.high, detail
            if linked:
                a = max(linked, key=lambda x: x["size"])
                size = a["size"] - dest_off
                if size > 0:
                    detail = f"{a['callee']}({a['size']}) [direct, {len(linked)} links disagree]"
                    return size, "heap", Confidence.low, detail

        # 1b. Out-param: an allocator that returns its buffer through a pointer
        #     argument (buffer reaches the dest via Ghidra's INDIRECT model).
        size = _outparam_capacity(func, allocs, dest_slice)
        if size is not None:
            return size, "heap", Confidence.high, f"alloc({size}) [out-param]"

    # 2. Heap, field-matched: an allocation stored into a field the sink's
    #    destination buffer is loaded from.
    alloc_by_field = allocation_fields(func, allocs)
    if alloc_by_field:
        matched = dest_fields(func, sink.dest_vn) & set(alloc_by_field)
        if matched:
            sizes = {alloc_by_field[f] for f in matched}
            if len(sizes) == 1:
                field = min(matched)
                size = alloc_by_field[field]
                detail = f"alloc({size}) @field {field[0]}+{field[1]}"
                return size, "heap", Confidence.high, detail
            # Several distinct fields map to different sizes: ambiguous link,
            # take the largest at low confidence.
            size = max(sizes)
            return (
                size,
                "heap",
                Confidence.low,
                f"alloc({size}) @field [{len(matched)} disagree]",
            )

    # 2b. Stack locals get their own tier before struct field gap — stack locals
    #     have known sizes from func.locals, while struct_field_capacity uses
    #     offset gaps between adjacent accesses which misidentifies adjacent
    #     stack variables as struct fields (e.g. rhostname[256] next to
    #     mdContext gets gap=112 instead of size=256).
    is_stack = sink.dest_vn is not None and _is_stack_dest(func, sink.dest_vn)
    ptr_w = _arch_pointer_width(func)
    _deref = None  # lazy: computed once, cached

    def _is_pointer_slot(cap, source):
        """True when cap ≤ pointer width and dest crosses a LOAD (pointer deref)."""
        nonlocal _deref
        if cap > ptr_w or source not in ("stack", "struct"):
            return False
        if _deref is None:
            _deref = dest_crosses_load(func, sink.dest_vn)
        return _deref

    if is_stack:
        local_cap, local_detail = _stack_local_capacity(func, sink.dest_vn)
        if local_cap is not None:
            if _is_pointer_slot(local_cap, "stack"):
                log.debug("pointer-slot cap=%d downgraded (stack) %s", local_cap, func.name)
                return local_cap, "stack", Confidence.low, local_detail
            return local_cap, "stack", Confidence.medium, local_detail

    # 2a'. Parameter-as-capacity: dest is a parameter buffer and the function
    #      bounds the copy length by another parameter that callers fix to a
    #      constant (the f(fd, buf, cap) idiom). Ground truth from the guard
    #      usage + call sites — trusted over the flaky struct field gap below.
    if not is_stack:
        pcap, pdetail = param_bound_capacity(func, sink, caller_ctx)
        if pcap is not None:
            return pcap, "param-bound", Confidence.medium, pdetail

    # 2b'. Struct field gap: dest is PTRADD/PTRSUB(param, N, ...) and another
    #      field-access op on the same param at a higher offset reveals the field
    #      boundary. Medium confidence. Skipped for stack dests (handled above).
    if not is_stack:
        field_gap_cap, field_gap_detail = struct_field_capacity(func, sink.dest_vn)
        if field_gap_cap is not None:
            if _is_pointer_slot(field_gap_cap, "struct"):
                log.debug("pointer-slot cap=%d downgraded (struct) %s", field_gap_cap, func.name)
                return field_gap_cap, "struct", Confidence.low, field_gap_detail
            return field_gap_cap, "struct", Confidence.medium, field_gap_detail

    # 2c. Cross-function field-matched: an allocation in ANOTHER function stored
    #     into a field the destination buffer is loaded from (via alloc_map.json).
    #     Variable-size entries (config-backed) prove the link but carry no
    #     concrete number here; the caller walk (2d) resolves their size floor.
    #     Colliding offsets from distinct base types with disagreeing sizes are
    #     not trusted (alloc_map.pick_field_cap).
    if global_field_caps and sink.dest_vn is not None:
        dest_flds = dest_fields(func, sink.dest_vn)
        for _base_key, offset in dest_flds:
            if offset == 0:
                # Offset 0 is the first field of every struct.  Trust it
                # only when the dest pointer carries a type annotation that
                # matches an alloc_map entry's base_type.
                candidates = global_field_caps.get(0, [])
                dest_type = _base_type_from_key(func, _base_key)
                if dest_type is None:
                    continue
                typed = [c for c in candidates if c.base_type == dest_type]
                if not typed:
                    continue
                pick = pick_field_cap(typed)
            else:
                pick = pick_field_cap(global_field_caps.get(offset, []))
            if pick is not None:
                conf = Confidence.low
                cg = caller_ctx.get("callgraph") if caller_ctx else None
                if (
                    cg
                    and pick.function_addr
                    and _alloc_reachable(cg, func.entry, pick.function_addr)
                ):
                    conf = Confidence.medium
                detail = f"{pick.detail} [cross-func @field+{offset}]"
                return pick.size, "heap", conf, detail

    # 2d. Caller param: dest traces to a function parameter whose caller passes
    #     a buffer — a stack local, an alloc-map struct field, or the caller's
    #     own parameter (bounded recursive walk up the callgraph).
    caller_cap = caller_param_capacity(func, sink.dest_vn, caller_ctx, global_field_caps)
    if caller_cap is not None:
        c_size, c_src = caller_cap[0], caller_cap[1]
        if _is_pointer_slot(c_size, c_src):
            log.debug("pointer-slot cap=%d downgraded (caller-%s) %s", c_size, c_src, func.name)
            return (c_size, c_src, Confidence.low, caller_cap[3])
        return caller_cap

    # 3. Heap, unmatched — fall back to a single / smallest allocation.
    if len(allocs) == 1:
        a = allocs[0]
        return a["size"], "heap", Confidence.low, f"{a['callee']}({a['size']}) [unlinked]"
    if len(allocs) > 1:
        a = min(allocs, key=lambda x: x["size"])
        detail = f"{a['callee']}({a['size']}) [min of {len(allocs)}, unlinked]"
        return a["size"], "heap", Confidence.low, detail

    # 4. Stack extent fallback (low confidence). Specific local match (4a) is
    #    handled at tier 2b for stack dests. This is 4b only: largest local.
    if is_stack:
        stack = _stack_capacity(func)
        if stack is not None:
            return stack, "stack", Confidence.low, f"stack extent {stack}"

    log.debug("no capacity recovered for sink %s in %s", sink.callee, func.name)
    return None, None, None, None
