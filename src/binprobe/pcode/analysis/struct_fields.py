"""Struct field capacity from pointer-offset gaps.

When a copy destination is a struct field accessed at a constant offset from a
base pointer, and the same function accesses another field on that base at a
higher offset, the byte gap between the two offsets is an upper bound on the
field size.  Uses :func:`resolve_pointer` so the offset arithmetic works for
PTRADD (MIPS/ARM), PTRSUB (MIPS/ARM), and INT_ADD (x86-64), and the base may
be a function parameter, a CALL return, or a phi-merged pointer.
"""

from __future__ import annotations

from ..ir.model import op_output_vn
from .dataflow import OFFSET_OPS
from .pointers import resolve_pointer

# Arches where Ghidra doesn't propagate param types to register varnodes.
# Maps arch family → {register_name: param_index}. Param index selects the
# corresponding local (sorted by stack offset) to read the DWARF type from.
_ARCH_PARAM_REGISTERS: dict[str, dict[str, int]] = {
    "MIPS": {"a0": 0, "a1": 1, "a2": 2, "a3": 3, "a4": 4, "a5": 5, "a6": 6, "a7": 7},
}


def collect_field_offsets(func, base_key, min_offset=0):
    """All pointer-offset accesses on *base_key* above *min_offset*."""
    offsets: set[int] = set()
    for op in func.ops:
        if op.get("op") not in OFFSET_OPS:
            continue
        out_vn = op_output_vn(op)
        if out_vn is None:
            continue
        op_base, op_off = resolve_pointer(func, out_vn)
        if op_base == base_key and op_off > min_offset:
            offsets.add(op_off)
    return offsets


def struct_field_capacity(func, dest_vn, exclude_offsets=None):
    """Infer capacity from the gap between consecutive struct field offsets.

    *exclude_offsets*, when given, is a set of offsets to skip — typically the
    offsets of a STORE group so that intra-group byte offsets (inlined copies)
    don't create artificial 1-byte gaps.

    Returns ``(capacity, detail)`` or ``(None, None)``.
    """
    if dest_vn is None:
        return None, None
    base_key, dest_offset = resolve_pointer(func, dest_vn)
    if base_key is None or dest_offset <= 0:
        return None, None
    higher = sorted(
        o
        for o in collect_field_offsets(func, base_key, dest_offset)
        if exclude_offsets is None or o not in exclude_offsets
    )
    if not higher:
        return None, None
    gap = higher[0] - dest_offset
    if gap <= 0:
        return None, None
    return gap, f"struct field gap {dest_offset}..{higher[0]}"


def field_gap_at_offset(func, base_key, min_offset):
    """Capacity from struct field gap at a given offset on *base_key*.

    Like :func:`struct_field_capacity` but takes a precomputed base_key and
    offset, allowing offset 0. Returns the gap in bytes, or None.
    """
    offsets = collect_field_offsets(func, base_key, min_offset)
    if not offsets:
        return None
    return min(offsets) - min_offset


def _type_to_struct(vtype, struct_map):
    if not vtype or vtype.startswith(("undefined", "byte", "int", "uint", "long", "void")):
        return None
    tname = vtype.replace(" *", "").replace("*", "").strip()
    return tname if struct_map.struct_size(tname) is not None else None


def _locals_param_type(func, base_key, struct_map, param_regs):
    param = base_key.split("/")[0]
    reg = None
    for _vn_id, info in func.varnodes.items():
        if info.get("highvar", "") == param:
            reg = (info.get("storage") or {}).get("register")
            break
    if reg is None or reg not in param_regs:
        return None
    idx = param_regs[reg]
    params = sorted(
        (loc for loc in func.locals if loc.get("storage", {}).get("kind") == "stack"),
        key=lambda loc: loc.get("storage", {}).get("stack_offset", 999),
    )
    if idx >= len(params):
        return None
    return _type_to_struct(params[idx].get("type", ""), struct_map)


def _varnode_type(func, base_key, struct_map):
    param = base_key.split("/")[0]
    for _vn_id, info in func.varnodes.items():
        if info.get("highvar", "") != param:
            continue
        tname = _type_to_struct(info.get("type", ""), struct_map)
        if tname is not None:
            return tname
    return None


def varnode_base_type(func, base_key, struct_map):
    if struct_map is None:
        return None
    arch_family = (getattr(func, "arch", "") or "").split(":")[0]
    param_regs = _ARCH_PARAM_REGISTERS.get(arch_family)
    if param_regs is not None:
        result = _locals_param_type(func, base_key, struct_map, param_regs)
        if result is not None:
            return result
    return _varnode_type(func, base_key, struct_map)


def varnode_struct_capacity(func, base_key, offset, struct_map):
    if struct_map is None:
        return None, None
    tname = varnode_base_type(func, base_key, struct_map)
    if tname is None:
        return None, None
    return struct_map.field_capacity(tname, offset)
