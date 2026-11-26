"""Guard bound constant extraction and plausibility checks.

Extracts the numeric constant from the non-length operand of a guard compare.
Walks the SSA def-chain through arithmetic ops (ADD/SUB/MULT/shift),
accumulating the constant value.  Stops at non-foldable ops (LOAD, STORE,
CALL, PTRADD, PTRSUB, function parameters, phi nodes).
"""

from ..ir.model import input_const, input_vn

GUARD_MIN = 16
GUARD_MAX = 0x1000000
BITMASK_FLOOR = 0xFFF00000

SIGNED_CMP = {"INT_SLESS", "INT_SLESSEQUAL"}
UNSIGNED_CMP = {"INT_LESS", "INT_LESSEQUAL"}
COMPARE_OPS = SIGNED_CMP | UNSIGNED_CMP
LE_OPS = {"INT_LESSEQUAL", "INT_SLESSEQUAL"}

_TRANSPARENT = {"COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE"}

_FOLDABLE = {"INT_ADD", "INT_SUB", "INT_MULT", "INT_LEFT", "INT_RIGHT"}


def plausible_guard(value):
    """True when ``value`` looks like a size bound, not a bitmask or flag."""
    return GUARD_MIN <= value <= GUARD_MAX and value < BITMASK_FLOOR


def _fold_const(func, vn_id, visited):
    """Walk arithmetic def-chain, accumulate constant."""
    if vn_id is None or vn_id in visited:
        return None
    visited.add(vn_id)
    dop = func.def_op(vn_id)
    if dop is None:
        return None
    opcode = dop.get("op")
    if opcode in _TRANSPARENT:
        dinputs = dop.get("inputs", [])
        if not dinputs:
            return None
        c = input_const(dinputs[0])
        if c is not None:
            return c
        sub_vn = input_vn(dinputs[0])
        return _fold_const(func, sub_vn, visited)
    if opcode not in _FOLDABLE:
        return None
    dinputs = dop.get("inputs", [])
    const_val = None
    var_vn = None
    const_is_first = False
    for idx, di in enumerate(dinputs):
        c = input_const(di)
        if c is not None:
            const_val = c
            const_is_first = idx == 0
        else:
            v = input_vn(di)
            if v is not None:
                var_vn = v
    if const_val is None:
        return None
    base = _fold_const(func, var_vn, visited) if var_vn else 0
    if base is None:
        base = 0
    if opcode == "INT_ADD":
        return base + const_val
    if opcode == "INT_SUB":
        return (const_val - base) if const_is_first else (base - const_val)
    if opcode == "INT_MULT":
        return base * const_val if base else const_val
    if opcode == "INT_LEFT":
        return base << const_val if base else const_val
    if opcode == "INT_RIGHT":
        return base >> const_val if base else const_val
    return const_val


def bound_operand_const(func, cmp_op, bound_idx):
    """Constant on the bound operand (the non-length side).

    Walks the full arithmetic def-chain to accumulate a constant that may be
    spread across multiple ops.
    """
    inputs = cmp_op.get("inputs", [])
    if bound_idx >= len(inputs):
        return None
    inp = inputs[bound_idx]
    direct = input_const(inp)
    if direct is not None:
        return direct
    vn_id = input_vn(inp)
    if vn_id is None:
        return None
    return _fold_const(func, vn_id, set())
