"""Struct field capacity from PTRADD/PTRSUB offset gaps.

When a copy destination is a struct field accessed via PTRADD or PTRSUB on a
pointer parameter, and the same function accesses the next higher field on that
base, the byte gap between the two offsets is an upper bound on the field size.
"""

from __future__ import annotations

from ..ir.model import input_const, input_vn
from .callers import base_varnode

_FIELD_OPS = {"PTRADD", "PTRSUB"}


def _field_byte_offset(op):
    """Byte offset of a PTRADD/PTRSUB op, or None if inputs are not constant."""
    opcode = op.get("op")
    inputs = op.get("inputs", [])
    if opcode == "PTRADD":
        if len(inputs) < 3:
            return None
        idx = input_const(inputs[1])
        elem = input_const(inputs[2])
        if idx is None or elem is None:
            return None
        return idx * elem
    if opcode == "PTRSUB":
        if len(inputs) < 2:
            return None
        return input_const(inputs[1])
    return None


def _is_param_varnode(func, vn_id):
    """True if varnode is a function parameter (no def, register storage)."""
    info = func.varnodes.get(vn_id, {})
    if info.get("highvar", "").startswith("param_"):
        return True
    storage = info.get("storage") or {}
    if storage.get("kind") == "register" and func.def_op(vn_id) is None:
        return True
    return False


def struct_field_capacity(func, dest_vn):
    """Infer capacity from the gap between consecutive struct field offsets.

    Returns ``(capacity, detail)`` or ``(None, None)``.
    """
    if dest_vn is None:
        return None, None

    root = base_varnode(func, dest_vn)
    if root is None or not _is_param_varnode(func, root):
        return None, None

    dest_def = func.def_op(dest_vn)
    if dest_def is None or dest_def.get("op") not in _FIELD_OPS:
        return None, None
    dest_offset = _field_byte_offset(dest_def)
    if dest_offset is None or dest_offset < 0:
        return None, None

    offsets: set[int] = set()
    for op in func.ops:
        if op.get("op") not in _FIELD_OPS:
            continue
        inputs = op.get("inputs", [])
        if not inputs:
            continue
        base_vn_id = input_vn(inputs[0])
        if base_vn_id is None:
            continue
        op_root = base_varnode(func, base_vn_id)
        if op_root != root:
            continue
        byte_off = _field_byte_offset(op)
        if byte_off is not None and byte_off >= 0:
            offsets.add(byte_off)

    higher = sorted(o for o in offsets if o > dest_offset)
    if not higher:
        return None, None

    gap = higher[0] - dest_offset
    if gap <= 0:
        return None, None

    detail = f"struct field gap {dest_offset}..{higher[0]}"
    return gap, detail
