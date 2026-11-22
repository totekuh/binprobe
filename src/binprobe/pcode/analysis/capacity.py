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
from ..ir.model import input_const, input_vn, op_output_vn
from .allocs import find_allocations
from .dataflow import backward_slice
from .pointers import dest_fields, resolve_pointer

log = logging.getLogger(__name__)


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


_PTR_TRANSPARENT = {"CAST", "COPY", "INT_ZEXT", "INT_SEXT", "SUBPIECE", "MULTIEQUAL"}
_PTR_ADDSUB = {"INT_ADD", "PTRADD", "INT_SUB", "PTRSUB"}


def _base_varnode(func, vn, _depth=0):
    """Root varnode a pointer is based on (folding transparent + add/sub), or None.

    Mirrors :func:`pointers.resolve_pointer` but yields the base *varnode* so its
    storage kind can be inspected. Returns None when the base is produced by a
    LOAD/CALL/etc (no simple backing varnode).
    """
    if vn is None or _depth > 64:
        return None
    op = func.def_op(vn)
    if op is None:
        return vn  # root: parameter / global / stack slot, no in-function def
    oc = op.get("op")
    inputs = op.get("inputs", [])
    if oc in _PTR_TRANSPARENT and inputs:
        return _base_varnode(func, input_vn(inputs[0]), _depth + 1)
    if oc in _PTR_ADDSUB:
        vns = [input_vn(i) for i in inputs]
        consts = [input_const(i) for i in inputs]
        if len(inputs) >= 2 and vns[0] is not None and consts[1] is not None:
            return _base_varnode(func, vns[0], _depth + 1)
        if len(inputs) >= 2 and vns[1] is not None and consts[0] is not None:
            return _base_varnode(func, vns[1], _depth + 1)
        if vns and vns[0] is not None:
            return _base_varnode(func, vns[0], _depth + 1)
    return None


def _is_stack_dest(func, dest_vn):
    """True only if the destination buffer is based on a stack slot."""
    base = _base_varnode(func, dest_vn)
    if base is None:
        return False
    storage = (func.varnodes.get(base, {}).get("storage")) or {}
    return storage.get("kind") == "stack"


def _stack_capacity(func):
    """Largest recovered stack-local extent, or None."""
    best = None
    for loc in func.locals:
        size = loc.get("size")
        arr = loc.get("array") or {}
        if arr.get("elem_size") and arr.get("count"):
            size = arr["elem_size"] * arr["count"]
        if isinstance(size, int) and size > 0 and (best is None or size > best):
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


def _dest_param_index(func, dest_vn):
    """If dest traces to a function parameter, return its 0-based index, else None."""
    base = _base_varnode(func, dest_vn)
    if base is None:
        return None
    vn_info = func.varnodes.get(base, {})
    hv = vn_info.get("highvar", "")
    if not hv.startswith("param_"):
        return None
    try:
        return int(hv.split("_")[1]) - 1
    except (IndexError, ValueError):
        return None


def _dest_param_offset(func, dest_vn):
    """Constant offset added to the base parameter pointer, or 0."""
    _, offset = resolve_pointer(func, dest_vn)
    return offset


def _caller_param_capacity(func, sink, caller_ctx):
    """Capacity from the caller's stack local passed as a parameter.

    When the sink's destination traces to a function parameter, look up callers
    via the callgraph, find the corresponding argument at the call site, and
    recover its size from the caller's stack locals.
    """
    if caller_ctx is None or sink.dest_vn is None:
        return None
    callgraph = caller_ctx.get("callgraph")
    decomp_dir = caller_ctx.get("decomp_dir")
    func_addr = caller_ctx.get("func_addr")
    if not callgraph or not decomp_dir or not func_addr:
        return None

    param_idx = _dest_param_index(func, sink.dest_vn)
    if param_idx is None:
        return None
    write_offset = _dest_param_offset(func, sink.dest_vn)

    caller_addrs = callgraph.get(func_addr, [])
    if not caller_addrs:
        return None

    from ..ir.model import Func as FuncModel
    from .callers import find_caller_pcode

    caller_files = find_caller_pcode(decomp_dir, caller_addrs)
    for _addr, pcode_path in caller_files.items():
        try:
            caller = FuncModel.load(pcode_path)
        except (ValueError, KeyError, OSError):
            continue
        for call in caller.calls:
            if call.get("callee_addr") != func_addr:
                continue
            args = call.get("args", [])
            if param_idx >= len(args):
                continue
            arg = args[param_idx]
            arg_vn = arg.get("vn")
            if arg_vn is None:
                continue
            arg_slice, arg_consts = backward_slice(caller, arg_vn)
            stack_offset = None
            for c in arg_consts:
                if isinstance(c, int) and c < 0:
                    stack_offset = c
                    break
            if stack_offset is None:
                continue
            for loc in caller.locals:
                stor = loc.get("storage", {})
                if stor.get("kind") != "stack":
                    continue
                loc_off = stor.get("stack_offset")
                if loc_off is None or loc_off != stack_offset:
                    continue
                loc_size = loc.get("size", 0)
                arr = loc.get("array") or {}
                if arr.get("elem_size") and arr.get("count"):
                    loc_size = arr["elem_size"] * arr["count"]
                if loc_size <= 0:
                    continue
                usable = loc_size - write_offset if write_offset >= 0 else loc_size
                if usable <= 0:
                    continue
                detail = (
                    f"{loc.get('name', '?')}[{loc_size}] @{caller.name}"
                    f" [caller stack, param {param_idx}, offset {write_offset}]"
                )
                return usable, "stack", Confidence.low, detail
    return None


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

    # 2b. Cross-function field-matched: an allocation in ANOTHER function stored
    #     into a field the destination buffer is loaded from (via alloc_map.json).
    if global_field_caps and sink.dest_vn is not None:
        dest_flds = dest_fields(func, sink.dest_vn)
        for _base_key, offset in dest_flds:
            matches = global_field_caps.get(offset)
            if not matches:
                continue
            if len(matches) == 1:
                size, detail = matches[0]
                return size, "heap", Confidence.low, f"{detail} [cross-func @field+{offset}]"
            size, detail = min(matches, key=lambda x: x[0])
            return (
                size,
                "heap",
                Confidence.low,
                f"{detail} [cross-func @field+{offset}, {len(matches)} matches]",
            )

    # 2c. Caller param: dest traces to a function parameter whose caller passes
    #     a stack local — recover the local's size minus the write offset.
    caller_cap = _caller_param_capacity(func, sink, caller_ctx)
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

    # 4. Stack — a loose fallback (largest recovered local), applied ONLY when the
    #    destination is actually based on a stack slot. A param/global/heap
    #    destination with an unrelated scratch local must not borrow that local's
    #    size as capacity.
    if sink.dest_vn is not None and _is_stack_dest(func, sink.dest_vn):
        stack = _stack_capacity(func)
        if stack is not None:
            return stack, "stack", Confidence.low, f"stack extent {stack}"

    log.debug("no capacity recovered for sink %s in %s", sink.callee, func.name)
    return None, None, None, None
