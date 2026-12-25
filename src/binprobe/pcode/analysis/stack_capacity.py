"""Stack-local capacity helpers.

Matches a copy destination to its stack local's size — either the exact
local by offset (medium confidence) or the largest local in the frame
(low, fallback).  Handles x86-64 (positive RSP offsets) and MIPS/ARM
(unsigned 32-bit offsets needing sign-extension).
"""

from .callers import base_varnode as _base_varnode
from .pointers import resolve_pointer

_SP_REGISTERS = frozenset({"RSP", "ESP", "SP", "sp", "r1", "_r1"})


def is_stack_dest(func, dest_vn):
    """True only if the destination buffer is based on a stack slot.

    Excludes function parameters that happen to have ``storage.kind == "stack"``
    on i686 (stack-passed args have positive stack offsets; locals have negative).
    """
    base = _base_varnode(func, dest_vn)
    if base is None:
        return False
    storage = func.storage(base)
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


_MAX_FRAGMENT_SIZE = 8


def _contiguous_extent(func, matched_offset):
    """Sum contiguous locals starting from *matched_offset* (ascending abs offset).

    When Ghidra breaks a large array into individually-named small locals
    (2-4 bytes each), we merge the contiguous region.  Only merges when the
    matched local itself is small (``<= _MAX_FRAGMENT_SIZE``); a large local
    (e.g. 64 bytes) is its own variable, not a Ghidra-split fragment.
    Returns total byte extent, or None.
    """
    sorted_locals = sorted(
        (
            (abs(loc.get("storage", {}).get("stack_offset", 0)), loc)
            for loc in func.locals
            if loc.get("storage", {}).get("stack_offset") is not None
        ),
        key=lambda x: x[0],
    )
    start_idx = None
    for i, (off, _loc) in enumerate(sorted_locals):
        if off == matched_offset:
            start_idx = i
            break
    if start_idx is None:
        return None
    first_sz = _local_size(sorted_locals[start_idx][1])
    if first_sz is None or first_sz > _MAX_FRAGMENT_SIZE:
        return None
    total = 0
    expected_next = matched_offset
    for off, loc in sorted_locals[start_idx:]:
        sz = _local_size(loc)
        if sz is None or sz > _MAX_FRAGMENT_SIZE:
            break
        if off > expected_next:
            break
        total += sz
        expected_next = off + sz
    return total if total > 0 else None


def stack_local_capacity(func, dest_vn):
    """Match a specific stack local by resolved pointer offset.

    When the matched local is small but adjacent locals form a contiguous
    region (Ghidra-split array), the merged extent is returned instead.

    Returns ``(size, detail)`` or ``(None, None)``.
    """
    base_key, ptr_offset = resolve_pointer(func, dest_vn)
    if base_key is None or ptr_offset == 0:
        return None, None
    ptr_offset = abs(ptr_offset)
    for loc in func.locals:
        so = loc.get("storage", {}).get("stack_offset")
        if so is None:
            continue
        local_start = abs(so)
        size = _local_size(loc)
        if size is None:
            continue
        if local_start == ptr_offset:
            merged = _contiguous_extent(func, local_start)
            if merged is not None and merged > size:
                name = loc.get("name", f"local@{so}")
                return merged, f"stack local {name}[{merged}] (merged)"
            name = loc.get("name", f"local@{so}")
            return size, f"stack local {name}[{size}]"
        if local_start > ptr_offset >= local_start - size + 1:
            intra = local_start - ptr_offset
            remaining = size - intra
            if remaining > 0:
                name = loc.get("name", f"local@{so}")
                return remaining, f"stack local {name}[{size}]+{intra}"
    return None, None


def stack_capacity(func):
    """Largest recovered stack-local extent, or None."""
    best = None
    for loc in func.locals:
        size = _local_size(loc)
        if size is not None and (best is None or size > best):
            best = size
    return best
