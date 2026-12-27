"""Guard bound constant extraction and plausibility checks.

Extracts the numeric constant from the non-length operand of a guard compare.
Walks the SSA def-chain through arithmetic ops (ADD/SUB/MULT/shift),
accumulating the constant value.  Stops at non-foldable ops (LOAD, STORE,
CALL, PTRADD, PTRSUB, function parameters, phi nodes).

Partial mode (``_fold_const_partial``): when the bound expression contains
variables (phi, LOAD, param), returns the constant additive component by
treating unknown variables as 0 (minimum unsigned value).  This gives a
conservative lower bound: if even the minimum exceeds capacity, the guard is
definitely insufficient.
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


def _fold_const_partial(func, vn_id, visited):
    """Like ``_fold_const`` but treats non-foldable terminals as 0.

    Returns the constant additive component of the expression, giving a
    conservative lower bound on the actual value (unsigned).  Phi nodes
    (MULTIEQUAL) return the minimum of their foldable inputs.
    """
    if vn_id is None or vn_id in visited:
        return 0
    visited.add(vn_id)
    dop = func.def_op(vn_id)
    if dop is None:
        return 0
    opcode = dop.get("op")
    if opcode in TRANSPARENT_OPS:
        dinputs = dop.get("inputs", [])
        if not dinputs:
            return 0
        c = input_const(dinputs[0])
        if c is not None:
            return c
        return _fold_const_partial(func, input_vn(dinputs[0]), visited)
    if opcode == "MULTIEQUAL":
        dinputs = dop.get("inputs", [])
        vals = []
        for di in dinputs:
            c = input_const(di)
            if c is not None:
                vals.append(c)
            else:
                v = input_vn(di)
                if v is not None:
                    vals.append(_fold_const_partial(func, v, set(visited)))
                else:
                    vals.append(0)
        return min(vals) if vals else 0
    if opcode not in _FOLDABLE:
        return 0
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
        return 0
    if var_vn is None:
        return const_val
    base = _fold_const_partial(func, var_vn, visited)
    if opcode == "INT_ADD":
        return base + const_val
    # For SUB/MULT/SHIFT, treating an opaque variable as 0 does NOT give a
    # lower bound (SUB(256,0)=256 is the MAX, not min). Only return a non-zero
    # result when the sub-chain folded to a real value (base came from a
    # concrete constant path, not a zero-substituted opaque terminal).
    exact = _fold_const(func, var_vn, set())
    if exact is None:
        return 0
    if opcode == "INT_SUB":
        return (const_val - exact) if const_is_first else (exact - const_val)
    if opcode == "INT_MULT":
        return exact * const_val
    if opcode == "INT_LEFT":
        return exact << const_val
    if opcode == "INT_RIGHT":
        return exact >> const_val
    return const_val


def partial_bound_const(func, cmp_op, bound_idx):
    """Conservative lower bound on the guard constant when exact folding fails.

    Returns the constant additive component of the bound expression, treating
    phi nodes and LOADs as 0.  Returns ``None`` only when the bound operand
    has no varnode (pure constant should have been caught by the caller).
    """
    inputs = cmp_op.get("inputs", [])
    if bound_idx >= len(inputs):
        return None
    inp = inputs[bound_idx]
    c = input_const(inp)
    if c is not None:
        return c
    vn_id = input_vn(inp)
    if vn_id is None:
        return None
    return _fold_const_partial(func, vn_id, set())
