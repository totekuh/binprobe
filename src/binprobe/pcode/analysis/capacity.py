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

from ...confidence import Confidence
from ..ir.model import input_vn, op_output_vn
from .alloc_map import pick_field_cap
from .allocs import find_allocations
from .callers import base_varnode as _base_varnode
from .callers import caller_param_capacity
from .dataflow import backward_slice
from .pointers import dest_fields, resolve_pointer
from .struct_fields import struct_field_capacity

log = logging.getLogger(__name__)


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
    """
    fields = {}
    if allocs is None:
        allocs = find_allocations(func)
    if not allocs:
        return fields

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
            reached, _ = backward_slice(func, value_vn)
            if ret in reached:
                field = resolve_pointer(func, input_vn(inputs[1]))
                if field[0] is not None:
                    fields.setdefault(field, a["size"])
                break
    return fields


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


_SP_REGISTERS = frozenset({"RSP", "ESP", "SP", "sp", "r1"})


def _is_stack_dest(func, dest_vn):
    """True only if the destination buffer is based on a stack slot.

    Excludes function parameters that happen to have ``storage.kind == "stack"``
    on i686 (stack-passed args have positive stack offsets; locals have negative).
    """
    base = _base_varnode(func, dest_vn)
    if base is None:
        return False
    storage = (func.varnodes.get(base, {}).get("storage")) or {}
    if storage.get("kind") == "stack":
        so = storage.get("stack_offset")
        if isinstance(so, int) and so > 0:
            return False
        return True
    if storage.get("register") in _SP_REGISTERS:
        return True
    return False


def _local_size(loc):
    """Effective size of a local variable (array elem*count if applicable)."""
    size = loc.get("size")
    arr = loc.get("array") or {}
    if arr.get("elem_size") and arr.get("count"):
        size = arr["elem_size"] * arr["count"]
    if isinstance(size, int) and size > 0:
        return size
    return None


def _sign_extend(value, bits):
    """Sign-extend an integer to ``bits`` width."""
    mask = (1 << bits) - 1
    value = value & mask
    if value & (1 << (bits - 1)):
        value -= 1 << bits
    return value


def _ptr_width(func):
    """Pointer width in bits from arch string (e.g. ``MIPS:LE:32:default`` → 32)."""
    for part in func.arch.split(":"):
        if part.isdigit():
            return int(part)
    return 64


def _stack_local_capacity(func, dest_vn):
    """Match a specific stack local by resolved pointer offset.

    On x86-64, Ghidra accesses stack locals as RSP + positive offset. On
    MIPS/ARM (32-bit), ``resolve_pointer`` folds unsigned 32-bit stack offsets
    (e.g. ``0xFFFFFF78``) into large Python ints that need sign-extension to
    recover the actual negative offset (``-0x88 = -136``). After sign-extension,
    ``abs(ptr_offset)`` matches ``abs(local.stack_offset)``.

    Returns ``(size, detail)`` or ``(None, None)``.
    """
    base_key, ptr_offset = resolve_pointer(func, dest_vn)
    if base_key is None or ptr_offset == 0:
        return None, None
    width = _ptr_width(func)
    if width < 64:
        ptr_offset = _sign_extend(ptr_offset, width)
    ptr_offset = abs(ptr_offset)
    for loc in func.locals:
        so = loc.get("storage", {}).get("stack_offset")
        if so is None:
            continue
        local_start = abs(so)
        size = _local_size(loc)
        if size is None:
            continue
        # Exact start or write offset into this local
        if local_start == ptr_offset:
            name = loc.get("name", f"local@{so}")
            return size, f"stack local {name}[{size}]"
        if local_start > ptr_offset >= local_start - size + 1:
            intra = local_start - ptr_offset
            remaining = size - intra
            if remaining > 0:
                name = loc.get("name", f"local@{so}")
                return remaining, f"stack local {name}[{size}]+{intra}"
    return None, None


def _stack_capacity(func):
    """Largest recovered stack-local extent, or None."""
    best = None
    for loc in func.locals:
        size = _local_size(loc)
        if size is not None and (best is None or size > best):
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
    len_slice, _ = backward_slice(func, sink.length_vn)
    return [
        a
        for a in allocs
        if not (
            a["unknown"] and a["var_arg_vns"] and any(v in len_slice for v in a["var_arg_vns"])
        )
    ]


def recover_capacity(func, sink, allocs=None, global_field_caps=None, caller_ctx=None):
    """Capacity for a specific ``sink``: ``(capacity, source, confidence, detail)``.

    ``confidence`` is ``high`` only when the destination buffer is linked to its
    allocation. When several equally-linked allocations disagree on size the
    largest is taken (least likely to invent an overflow) and confidence drops to
    ``low``. ``allocs`` may be passed in to avoid recomputing
    :func:`find_allocations` per sink.
    """
    if allocs is None:
        allocs = find_allocations(func)
    all_allocs = allocs
    allocs = _drop_suspect_unknown(func, sink, allocs)

    # 1. Direct: the destination buffer derives from an allocation's return value
    #    (``p = alloc(n); memcpy(p, ...)``) — the strongest link.
    if allocs and sink.dest_vn is not None:
        dest_slice, _ = backward_slice(func, sink.dest_vn)
        linked = []
        for a in allocs:
            ret = _alloc_return_vn(func, a["seq"])
            if ret is not None and ret in dest_slice:
                linked.append(a)
        if linked:
            sizes = {a["size"] for a in linked}
            if len(sizes) == 1:
                a = linked[0]
                size = a["size"]
                return size, "heap", Confidence.high, f"{a['callee']}({size}) [direct]"
            # Equally-linked allocations disagree: take the largest and downgrade.
            a = max(linked, key=lambda x: x["size"])
            size = a["size"]
            detail = f"{a['callee']}({size}) [direct, {len(linked)} links disagree]"
            return size, "heap", Confidence.low, detail

        # 1b. Out-param: an allocator that returns its buffer through a pointer
        #     argument (buffer reaches the dest via Ghidra's INDIRECT model).
        size = _outparam_capacity(func, allocs, dest_slice)
        if size is not None:
            return size, "heap", Confidence.high, f"alloc({size}) [out-param]"

    # 2. Heap, field-matched: an allocation stored into a field the sink's
    #    destination buffer is loaded from.
    alloc_by_field = allocation_fields(func, all_allocs)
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
    if is_stack:
        local_cap, local_detail = _stack_local_capacity(func, sink.dest_vn)
        if local_cap is not None:
            return local_cap, "stack", Confidence.medium, local_detail

    # 2b'. Struct field gap: dest is PTRADD/PTRSUB(param, N, ...) and another
    #      field-access op on the same param at a higher offset reveals the field
    #      boundary. Medium confidence. Skipped for stack dests (handled above).
    if not is_stack:
        field_gap_cap, field_gap_detail = struct_field_capacity(func, sink.dest_vn)
        if field_gap_cap is not None:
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
                detail = f"{pick.detail} [cross-func @field+{offset}]"
                return pick.size, "heap", Confidence.low, detail

    # 2d. Caller param: dest traces to a function parameter whose caller passes
    #     a buffer — a stack local, an alloc-map struct field, or the caller's
    #     own parameter (bounded recursive walk up the callgraph).
    caller_cap = caller_param_capacity(func, sink.dest_vn, caller_ctx, global_field_caps)
    if caller_cap is not None:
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
