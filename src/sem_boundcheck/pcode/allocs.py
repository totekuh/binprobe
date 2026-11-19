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
from .model import input_const, input_vn, op_output_vn
from .pointers import dest_fields, resolve_pointer

# Well-known allocator names (kernel + libc). The generic ``"alloc" in name``
# test below catches most; this set covers names that lack the substring.
KNOWN_ALLOCATORS = {
    "malloc",
    "calloc",
    "realloc",
    "memalign",
    "posix_memalign",
    "kmemdup",
    "get_free_page",
    "get_free_pages",
    "__get_free_pages",
}

# Argument-position specs for *public* allocators. Each maps the callee to the
# 0-based index (into ``calls[].args``, target already stripped) of its byte-size
# argument, or a ``count``/``size`` pair whose product is the size. A known
# allocator is read ONLY at these positions, so a GFP-flags / skb-priority
# constant sitting in another argument can never masquerade as the size (the bug
# that read ``__kmalloc(var << 5, 0x20)`` as a 32-byte capacity). These are
# generic libc/kernel names, never any one driver's wrapper.
ALLOC_SPECS = {
    "kmalloc": {"size": 0},
    "kzalloc": {"size": 0},
    "__kmalloc": {"size": 0},
    "kmalloc_node": {"size": 0},
    "kvmalloc": {"size": 0},
    "kvzalloc": {"size": 0},
    "vmalloc": {"size": 0},
    "vzalloc": {"size": 0},
    "vmalloc_node": {"size": 0},
    "malloc": {"size": 0},
    "__alloc_skb": {"size": 0},
    "alloc_skb": {"size": 0},
    "dev_alloc_skb": {"size": 0},
    "kcalloc": {"count": 0, "size": 1},
    "kmalloc_array": {"count": 0, "size": 1},
    "kvcalloc": {"count": 0, "size": 1},
    "calloc": {"count": 0, "size": 1},
    "realloc": {"size": 1},
    "krealloc": {"size": 1},
    "kmemdup": {"size": 1},
    "memalign": {"size": 1},
    "posix_memalign": {"size": 2},
    # devm_* managed allocators take the struct device as arg0, shifting the
    # size (and count) arguments right by one versus their plain counterparts.
    "devm_kmalloc": {"size": 1},
    "devm_kzalloc": {"size": 1},
    "devm_kcalloc": {"count": 1, "size": 2},
    "devm_kmalloc_array": {"count": 1, "size": 2},
}

# Allocators whose size argument is an order/page count, not a byte size.
SKIP_ALLOCATORS = {"get_free_page", "get_free_pages", "__get_free_pages"}

MIN_SIZE = 1
MAX_SIZE = 0x10000000  # ignore absurd constants (addresses, sentinels)


def _is_allocator(callee):
    name = callee.lower()
    if "alloc" in name:
        return True
    return callee in KNOWN_ALLOCATORS


def _const_at(args, idx):
    if idx >= len(args):
        return None
    return args[idx].get("const")


def _plausible_size(c):
    return c is not None and MIN_SIZE <= c <= MAX_SIZE


def _alloc_size(callee, args):
    """Plausible allocation size in bytes from a call's args, or None.

    Known public allocators are read strictly at their size (or count*size)
    argument position; a non-constant size argument yields ``None`` (a variable
    size cannot bound a buffer). Unknown ``alloc``-substring wrappers (e.g. a
    driver's own ``*_Allocate*`` or an OS ``*_alloc_mem`` helper, whose argument
    order is not known) fall back to the plausible size constants, preferring the
    largest, which keeps the single-constant case exact.
    """
    if callee in SKIP_ALLOCATORS:
        return None
    spec = ALLOC_SPECS.get(callee)
    if spec is not None:
        if "count" in spec:
            count = _const_at(args, spec["count"])
            size = _const_at(args, spec["size"])
            if _plausible_size(count) and _plausible_size(size):
                product = count * size
                return product if product <= MAX_SIZE else None
            return None
        size = _const_at(args, spec["size"])
        return size if _plausible_size(size) else None

    # Unknown wrapper: the argument order is not known, so the size can only be
    # the lone plausible-size constant (e.g. a driver's own ``*_Allocate*(ptr,
    # 2048)``). More than one plausible constant is ambiguous -> refuse. A
    # constant beside a VARIABLE argument is accepted here (the variable is often
    # a context pointer), but the caller (:func:`recover_capacity`) rejects it
    # when the copied length derives from that variable — the tell-tale sign the
    # constant is really a flag and the variable is the true size.
    return _lone_const_size(args)


def _lone_const_size(args):
    """The single plausible-size constant among ``args``, or None if not unique."""
    plausible = [
        c
        for c in (a.get("const") for a in args)
        if c is not None and MIN_SIZE <= c <= MAX_SIZE
    ]
    return plausible[0] if len(plausible) == 1 else None


def find_allocations(func):
    """All constant-sized allocations.

    Each entry is ``{seq, callee, size, addr, has_output}``. ``has_output`` is
    False for status-returning / out-param allocators (the buffer comes back
    through a pointer argument, not the call's return value); ``addr`` is the
    call's instruction address, used to tie an out-param allocation to the
    ``INDIRECT`` op that models its pointer write.
    """
    out = []
    for call in func.calls:
        callee = call.get("callee") or ""
        if not _is_allocator(callee):
            continue
        args = call.get("args", [])
        size = _alloc_size(callee, args)
        op = func.op(call["seq"])
        if size is None and callee not in ALLOC_SPECS and op_output_vn(op) is None:
            # Out-param allocator (void/no return): the buffer comes back through
            # a pointer argument, so a variable pointer arg is expected and the
            # lone plausible constant is the size.
            size = _lone_const_size(args)
        if size is None:
            continue
        out.append(
            {
                "seq": call["seq"],
                "callee": callee,
                "size": size,
                "addr": op.get("addr"),
                "has_output": op_output_vn(op) is not None,
                # Unknown wrappers carry a constant size whose meaning is not
                # certain; their variable args let the caller detect a flag
                # masquerading as the size (see ``recover_capacity``).
                "unknown": callee not in ALLOC_SPECS,
                "var_arg_vns": [
                    input_vn(a)
                    for a in args
                    if "const" not in a and input_vn(a) is not None
                ],
            }
        )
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


def _outparam_capacity(func, allocs, dest_slice):
    """Size of an out-param allocation whose buffer reaches ``dest_slice``.

    An allocator that returns its buffer through a pointer argument
    (``os_alloc_mem(&ptr, size)``, ``posix_memalign(&ptr, align, size)``) has no
    useful call return value; Ghidra models the pointer write as an ``INDIRECT``
    op carrying the allocating call's address. If such an INDIRECT's output is in
    the destination's backward slice, that allocation fills the sink buffer.
    Returns the smallest matched size (conservative), or None.
    """
    by_addr = {
        a["addr"]: a["size"]
        for a in allocs
        if not a["has_output"] and a["addr"] is not None
    }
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


def recover_capacity(func, sink):
    """Capacity for a specific ``sink``: ``(capacity, source, confidence, detail)``.

    ``confidence`` is ``high`` only when the destination buffer is linked to its
    allocation: either the sink writes the allocation's returned pointer directly,
    or the allocation is stored into a struct field the destination is loaded from.
    """
    allocs = find_allocations(func)

    # Drop any unknown-wrapper allocation whose constant size is untrustworthy:
    # the copied length derives from one of the wrapper's VARIABLE arguments,
    # which means that variable is the real buffer size and the lone constant is
    # a flag (e.g. ``p = acme(n, GFP); memcpy(p, src, n)``). Known allocators and
    # wrappers with only constant args are unaffected. Applied before every tier
    # so the flag can never surface as a capacity, not even as a low-confidence
    # single-allocation fallback.
    if sink.length_vn is not None:
        suspect = [a for a in allocs if a["unknown"] and a["var_arg_vns"]]
        if suspect:
            len_slice, _ = backward_slice(func, sink.length_vn)
            allocs = [
                a
                for a in allocs
                if not (
                    a["unknown"]
                    and a["var_arg_vns"]
                    and any(v in len_slice for v in a["var_arg_vns"])
                )
            ]

    # 1. Direct: the destination buffer derives from an allocation's return value
    #    (``p = alloc(n); memcpy(p, ...)``) — the strongest link.
    if allocs and sink.dest_vn is not None:
        dest_slice, _ = backward_slice(func, sink.dest_vn)
        for a in allocs:
            ret = _alloc_return_vn(func, a["seq"])
            if ret is not None and ret in dest_slice:
                size = a["size"]
                return size, "heap", "high", f"{a['callee']}({size}) [direct]"

        # 1b. Out-param: an allocator that returns its buffer through a pointer
        #     argument (buffer reaches the dest via Ghidra's INDIRECT model).
        size = _outparam_capacity(func, allocs, dest_slice)
        if size is not None:
            return size, "heap", "high", f"alloc({size}) [out-param]"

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

    # 3. Stack — a loose fallback (largest recovered local), applied ONLY when
    #    the destination is actually based on a stack slot. A param/global/heap
    #    destination with an unrelated scratch local must not borrow that local's
    #    size as capacity (that invents a bogus overflow for
    #    ``void f(char *buf){ char tmp[64]; memcpy(buf, ...); }`` and for
    #    ``p = kmalloc(n); memset(p, 0, m)``).
    if sink.dest_vn is not None and _is_stack_dest(func, sink.dest_vn):
        stack = _stack_capacity(func)
        if stack is not None:
            return stack, "stack", "low", f"stack extent {stack}"

    return None, None, None, None
