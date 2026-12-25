"""Allocator discovery and constant-size recovery.

Finds the constant-sized allocations in a function and the number of bytes each
reserves. Allocators are matched generically: any callee whose name
(case-insensitively) contains ``alloc``, plus a comprehensive catalog of known
allocator names. Public allocators are read at their known size (or count*size)
argument position (:data:`ALLOC_SPECS`); unknown wrappers fall back to a lone
plausible-size constant.

The allocator catalog is imported from ``ghidra_decomp.alloc_map.catalog`` at
module load — single source of truth shared with the decompiler. Binprobe-only
entries (not in ghidra-decomp) are overlaid afterward.

Linking an allocation to the buffer a sink writes, and the resulting capacity +
confidence, lives in :mod:`capacity`.
"""

from ghidra_decomp.alloc_map.catalog import DEFAULT_ALLOCATORS as _GD_CATALOG

from ..ir.model import input_vn, op_output_vn
from .dataflow import SliceTooLarge, backward_slice


def _translate_catalog(gd):
    """Convert ghidra-decomp catalog to binprobe ALLOC_SPECS / SKIP / KNOWN."""
    specs = {}
    skip = set()
    known = set()
    for name, entry in gd.items():
        known.add(name)
        if entry is None:
            skip.add(name)
            continue
        if "index" in entry:
            specs[name] = {"size": entry["index"]}
        elif "product" in entry:
            specs[name] = {"count": entry["product"][0], "size": entry["product"][1]}
    return specs, skip, known


_specs, _skip, _known = _translate_catalog(_GD_CATALOG)

# Binprobe-only entries not in ghidra-decomp catalog.
_specs.update(
    {
        "xmalloc": {"size": 0},
        "devm_kmalloc_array": {"count": 1, "size": 2},
        "vmalloc_node": {"size": 0},
    }
)

# Page-order allocators (size is an order exponent, not bytes) and
# slab-cache allocators whose size is implicit in the cache object.
_skip.update(
    {
        "get_free_page",
        "get_free_pages",
        "__get_free_pages",
        "alloc_pages",
        "kmem_cache_alloc_node",
    }
)
_known.update(_skip)

ALLOC_SPECS: dict = _specs
SKIP_ALLOCATORS: set = _skip
KNOWN_ALLOCATORS: set = _known

MIN_SIZE = 1
MAX_SIZE = 0x10000000  # ignore absurd constants (addresses, sentinels)


def _is_pointer_type(type_str):
    """True when a return/arg type string denotes a pointer (contains ``*``)."""
    return isinstance(type_str, str) and "*" in type_str


def _is_allocator(callee):
    name = callee.lower()
    if "alloc" in name:
        if "dealloc" in name or "free" in name or "unalloc" in name:
            return False
        # ``alloca`` is stack allocation, not a heap buffer whose constant size
        # bounds a destination; exclude it (and C++ ``std::*allocator`` type
        # names share the substring but are not call targets we size).
        if name == "alloca" or name.endswith("::alloca") or name.endswith("_alloca"):
            return False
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
    order is not known) fall back to the lone plausible size constant: a size is
    returned only when EXACTLY ONE plausible constant is present among the args
    (more than one is ambiguous and refused). ``find_allocations`` additionally
    gates this fallback on the call's return value being pointer-typed, so an
    ``int``-returning helper is not mistaken for a heap allocator.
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
        c for c in (a.get("const") for a in args) if c is not None and MIN_SIZE <= c <= MAX_SIZE
    ]
    return plausible[0] if len(plausible) == 1 else None


def alloc_const_size(callee, args):
    """Constant allocation size in bytes from a call's args, or ``None``.

    Delegates to the internal ``_alloc_size`` helper.  Exposed as public API so
    both the CALL-based and STORE-based unguarded checkers can use it.
    """
    return _alloc_size(callee, args)


def alloc_size_vns(callee, args):
    """Varnode ids of the allocator's size argument(s), or empty set.

    Known allocators use their spec'd size (and count) positions; unknown
    ``alloc``-substring wrappers check every variable argument.  Shared by
    the CALL-based and STORE-based unguarded checkers.
    """
    if callee in SKIP_ALLOCATORS:
        return set()
    spec = ALLOC_SPECS.get(callee)
    if spec is not None:
        indices = [spec["size"]]
        if "count" in spec:
            indices.append(spec["count"])
        out = set()
        for idx in indices:
            if idx < len(args):
                v = input_vn(args[idx])
                if v is not None:
                    out.add(v)
        return out
    # Unknown wrapper: any variable arg could be the size.
    return {input_vn(a) for a in args if input_vn(a) is not None}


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
        if callee in SKIP_ALLOCATORS:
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
        # Unknown-wrapper lone-const fallback: only trust the constant as a heap
        # capacity when the call returns a pointer. A known-typed non-pointer
        # return (e.g. ``allocate_id() -> int``) is not a buffer. Absent type
        # info (pre-schema-v9) keeps the permissive behaviour.
        ret_type = call.get("return_type")
        if (
            callee not in ALLOC_SPECS
            and op_output_vn(op) is not None
            and ret_type is not None
            and not _is_pointer_type(ret_type)
        ):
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
                    input_vn(a) for a in args if "const" not in a and input_vn(a) is not None
                ],
            }
        )
    return out


def find_alloc_for_dest(func, dest_vn, *, opaque=None):
    """Yield ``(call, ret_vn, dest_slice)`` for allocators whose return reaches *dest_vn*."""
    try:
        dest_slice, _ = backward_slice(func, dest_vn, opaque=opaque)
    except SliceTooLarge:
        return
    for call in func.calls:
        callee = call.get("callee") or ""
        if not _is_allocator(callee):
            continue
        seq = call.get("seq")
        if seq is None:
            continue
        ret_vn = op_output_vn(func.ops[seq]) if seq < len(func.ops) else None
        if ret_vn is not None and ret_vn in dest_slice:
            yield call, ret_vn, dest_slice
