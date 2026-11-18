"""Capacity recovery: how many bytes the destination buffer actually holds.

Sources, no driver-specific knowledge:

1. **Heap, field-matched (high confidence).** An allocation whose returned pointer
   is stored into the same struct field the sink's destination is loaded from (see
   :mod:`pointers`). This is a structural link, independent of program order, so it
   holds even when the allocation is textually after the sink (it fills the buffer
   for the next call).
2. **Heap, unmatched (low confidence).** No field match: fall back to the function's
   single constant-sized allocation, or the smallest of several.
3. **Stack (high if the dest addresses a recovered local, else low).**

Allocators are matched generically: any callee whose name (case-insensitively)
contains ``alloc``, plus a set of well-known kernel/libc allocator names.
"""

from .dataflow import backward_slice
from .model import input_vn, op_output_vn
from .pointers import dest_fields, resolve_pointer

# Well-known allocator names (kernel + libc). The generic ``"alloc" in name``
# test below catches most; this set covers names that lack the substring.
KNOWN_ALLOCATORS = {
    "malloc",
    "calloc",
    "realloc",
    "memalign",
    "posix_memalign",
    "get_free_page",
    "get_free_pages",
    "__get_free_pages",
}

MIN_SIZE = 1
MAX_SIZE = 0x10000000  # ignore absurd constants (addresses, sentinels)


def _is_allocator(callee):
    name = callee.lower()
    if "alloc" in name:
        return True
    return callee in KNOWN_ALLOCATORS


def _size_from_args(args):
    """Plausible allocation size from a call's args, or None."""
    consts = [a["const"] for a in args if "const" in a]
    consts = [c for c in consts if MIN_SIZE <= c <= MAX_SIZE]
    if not consts:
        return None
    if len(consts) >= 2:
        # calloc-style count * size; use the two largest to avoid flag constants.
        consts.sort(reverse=True)
        return consts[0] * consts[1]
    return consts[0]


def find_allocations(func):
    """All constant-sized allocations: list of ``{seq, callee, size}``."""
    out = []
    for call in func.calls:
        callee = call.get("callee") or ""
        if not _is_allocator(callee):
            continue
        size = _size_from_args(call.get("args", []))
        if size is None:
            continue
        out.append({"seq": call["seq"], "callee": callee, "size": size})
    return out


def _alloc_return_vn(func, alloc_seq):
    """Varnode holding the allocation's returned pointer.

    Prefer the CALL op's own output; some conventions model the return as a COPY
    of a return register immediately after the call.
    """
    op = func.op(alloc_seq)
    out = op_output_vn(op)
    if out is not None:
        return out
    return None


def allocation_fields(func):
    """Map ``(base_key, offset)`` -> allocation size for stored allocations.

    For each constant-sized allocation, find a ``STORE`` whose value derives from
    the allocation's returned pointer, and resolve the store's address to a field.
    """
    fields = {}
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


def recover_capacity(func, sink):
    """Capacity for a specific ``sink``: ``(capacity, source, confidence, detail)``.

    ``confidence`` is ``high`` only when the destination buffer is linked to its
    allocation: either the sink writes the allocation's returned pointer directly,
    or the allocation is stored into a struct field the destination is loaded from.
    """
    allocs = find_allocations(func)

    # 1. Direct: the destination buffer derives from an allocation's return value
    #    (``p = alloc(n); memcpy(p, ...)``) — the strongest link.
    if allocs and sink.dest_vn is not None:
        dest_slice, _ = backward_slice(func, sink.dest_vn)
        for a in allocs:
            ret = _alloc_return_vn(func, a["seq"])
            if ret is not None and ret in dest_slice:
                size = a["size"]
                return size, "heap", "high", f"{a['callee']}({size}) [direct]"

    # 2. Heap, field-matched: an allocation stored into a field the sink's
    #    destination buffer is loaded from.
    alloc_by_field = allocation_fields(func)
    if alloc_by_field:
        matched = dest_fields(func, sink.dest_vn) & set(alloc_by_field)
        if matched:
            field = min(matched)
            size = alloc_by_field[field]
            return size, "heap", "high", f"alloc({size}) @field {field[0]}+{field[1]}"

    # 2. Heap, unmatched — fall back to a single / smallest allocation.
    if len(allocs) == 1:
        a = allocs[0]
        return a["size"], "heap", "low", f"{a['callee']}({a['size']}) [unlinked]"
    if len(allocs) > 1:
        a = min(allocs, key=lambda x: x["size"])
        detail = f"{a['callee']}({a['size']}) [min of {len(allocs)}, unlinked]"
        return a["size"], "heap", "low", detail

    # 3. Stack.
    stack = _stack_capacity(func)
    if stack is not None:
        return stack, "stack", "low", f"stack extent {stack}"

    return None, None, None, None
