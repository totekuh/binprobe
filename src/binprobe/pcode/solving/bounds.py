"""Guard bound constant extraction and plausibility checks.

Extracts the numeric constant from the non-length operand of a guard compare.
Walks the SSA def-chain through arithmetic ops (ADD/SUB/MULT/shift),
accumulating the constant value.  Stops at non-foldable ops (LOAD, STORE,
CALL, PTRADD, PTRSUB, function parameters, phi nodes).
"""

from ..analysis.dataflow import TRANSPARENT_OPS
from ..ir.model import input_const, input_vn

GUARD_MAX = 0x1000000

SIGNED_CMP = {"INT_SLESS", "INT_SLESSEQUAL"}
UNSIGNED_CMP = {"INT_LESS", "INT_LESSEQUAL"}
COMPARE_OPS = SIGNED_CMP | UNSIGNED_CMP
ALL_COMPARE_OPS = COMPARE_OPS | {"INT_EQUAL", "INT_NOTEQUAL"}
LE_OPS = {"INT_LESSEQUAL", "INT_SLESSEQUAL"}

_FOLDABLE = {"INT_ADD", "INT_SUB", "INT_MULT", "INT_LEFT", "INT_RIGHT"}


def plausible_guard(value):
    """True when ``value`` looks like a size bound, not a bitmask or flag."""
    return 0 < value <= GUARD_MAX


def _fold_const(func, vn_id, visited, resolve_callee=None):
    """Walk arithmetic def-chain, accumulate constant."""
    if vn_id is None or vn_id in visited:
        return None
    visited.add(vn_id)
    dop = func.def_op(vn_id)
    if dop is None:
        return None
    opcode = dop.get("op")
    if opcode == "CALL" and resolve_callee:
        from ..analysis.dataflow import _try_resolve_call_const

        return _try_resolve_call_const(func, dop, resolve_callee, 0)
    if opcode in TRANSPARENT_OPS:
        dinputs = dop.get("inputs", [])
        if not dinputs:
            return None
        c = input_const(dinputs[0])
        if c is not None:
            return c
        sub_vn = input_vn(dinputs[0])
        return _fold_const(func, sub_vn, visited, resolve_callee)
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
    # ``has_var`` distinguishes "no variable operand, op is just the constant"
    # from "variable operand that folded to a real 0". The old ``if base``
    # guard conflated the two, so a sub-chain folding to 0 misfolded as
    # ``const_val`` instead of 0 (0 * c == 0, 0 << c == 0, 0 >> c == 0).
    has_var = var_vn is not None
    if has_var:
        base = _fold_const(func, var_vn, visited, resolve_callee)
        if base is None:
            return None
    else:
        base = 0
    if opcode == "INT_ADD":
        return base + const_val
    if opcode == "INT_SUB":
        return (const_val - base) if const_is_first else (base - const_val)
    if opcode == "INT_MULT":
        return base * const_val if has_var else const_val
    if opcode == "INT_LEFT":
        return base << const_val if has_var else const_val
    if opcode == "INT_RIGHT":
        return base >> const_val if has_var else const_val
    return const_val


def bound_operand_const(func, cmp_op, bound_idx, resolve_callee=None):
    """Constant on the bound operand (the non-length side).

    Walks the full arithmetic def-chain to accumulate a constant that may be
    spread across multiple ops. When *resolve_callee* is provided, follows
    CALL returns into small pure callees to recover wrapped constants.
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
    return _fold_const(func, vn_id, set(), resolve_callee=resolve_callee)
