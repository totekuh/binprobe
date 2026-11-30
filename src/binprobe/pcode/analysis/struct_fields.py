"""Struct field capacity from pointer-offset gaps.

When a copy destination is a struct field accessed at a constant offset from a
base pointer, and the same function accesses another field on that base at a
higher offset, the byte gap between the two offsets is an upper bound on the
field size.  Uses :func:`resolve_pointer` so the offset arithmetic works for
PTRADD (MIPS/ARM), PTRSUB (MIPS/ARM), and INT_ADD (x86-64), and the base may
be a function parameter, a CALL return, or a phi-merged pointer.
"""

from __future__ import annotations

from .pointers import resolve_pointer

_OFFSET_OPS = {"INT_ADD", "PTRADD", "PTRSUB", "INT_SUB"}


def struct_field_capacity(func, dest_vn):
    """Infer capacity from the gap between consecutive struct field offsets.

    Returns ``(capacity, detail)`` or ``(None, None)``.
    """
    if dest_vn is None:
        return None, None

    base_key, dest_offset = resolve_pointer(func, dest_vn)
    if base_key is None or dest_offset == 0:
        return None, None

    dest_abs = abs(dest_offset)

    offsets: set[int] = set()
    for op in func.ops:
        if op.get("op") not in _OFFSET_OPS:
            continue
        out_vn = (op.get("output") or {}).get("vn")
        if out_vn is None:
            continue
        op_base, op_off = resolve_pointer(func, out_vn)
        if op_base == base_key and op_off != 0:
            offsets.add(abs(op_off))

    higher = sorted(o for o in offsets if o > dest_abs)
    if not higher:
        return None, None

    gap = higher[0] - dest_abs
    if gap <= 0:
        return None, None

    return gap, f"struct field gap {dest_abs}..{higher[0]}"


def field_gap_at_offset(func, base_key, min_offset):
    """Capacity from struct field gap at a given offset on *base_key*.

    Like :func:`struct_field_capacity` but takes a precomputed base_key and
    offset, allowing offset 0. Returns the gap in bytes, or None.
    """
    offsets: set[int] = set()
    for op in func.ops:
        if op.get("op") not in _OFFSET_OPS:
            continue
        out_vn = (op.get("output") or {}).get("vn")
        if out_vn is None:
            continue
        op_base, op_off = resolve_pointer(func, out_vn)
        if op_base == base_key and op_off > min_offset:
            offsets.add(op_off)
    if not offsets:
        return None
    return min(offsets) - min_offset
