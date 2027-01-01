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


def bound_operand_const(func, cmp_op, bound_idx, resolve_callee=None, resolve_param=None):
    """Constant on the bound operand (the non-length side).

    Walks the full arithmetic def-chain to accumulate a constant that may be
    spread across multiple ops. When *resolve_callee* is provided, follows
    CALL returns into small pure callees to recover wrapped constants.

    When *resolve_param* is provided and arithmetic folding fails, the bound
    operand is offered to that callback (``vn_id -> int | None``): it resolves a
    bound that is one of *func*'s own parameters to the constant its callers
    pass (interprocedural upward constant recovery). This turns a guard like
    ``len < param_N`` — which otherwise reads as having no constant ceiling —
    into a concrete bound. The callback returns ``None`` when the operand is not
    a parameter or callers disagree, so folding is strictly more informed, never
    less.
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
    folded = _fold_const(func, vn_id, set(), resolve_callee=resolve_callee)
    if folded is not None:
        return folded
    if resolve_param is not None:
        return resolve_param(vn_id)
    return None


def value_upper_bound(func, vn_id, width):
    """Provable upper bound on a non-negative value, or ``None``.

    Returns ``B`` such that the value is in ``[0, B]`` (so its top bit is 0 — it
    cannot be a "negative" bit pattern), or ``None`` when non-negativity / a
    bound cannot be shown. Recurses through the zero-extension family:

    - ``INT_ZEXT`` from N bits → ``2**N - 1``
    - ``INT_AND`` with a constant mask ``m`` → ``m``
    - ``INT_OR`` / ``INT_LEFT`` / shifts of bounded operands → combined bit span
    - ``MULTIEQUAL`` → max of its inputs' bounds
    - ``INT_ADD`` of bounded operands → sum
    - ``CAST`` / ``COPY`` → passthrough
    - ``PTRADD`` / ``PTRSUB`` → ``2**(width-1) - 1`` (a buffer offset in a bounds
      check is non-negative; its concrete size is unknown but its top bit is 0)

    This is sound as an upper bound and lets the solver avoid the signed-wrap
    artifact where a provably-non-negative length (a zero-extended byte, a
    16-bit field assembled from bytes, a buffer-offset expression) is modelled as
    a free wide value that a signed guard admits as "negative" (huge unsigned).
    A genuinely signed length (not zext/pointer-rooted) returns ``None``, so the
    real signed-bypass bug class is still detected.
    """
    signed_max = (1 << (width - 1)) - 1

    def rec(cur, depth):
        if cur is None or depth > 12:
            return None
        dop = func.def_op(cur)
        if dop is None:
            return None
        oc = dop.get("op")
        ins = dop.get("inputs", [])
        if oc == "INT_ZEXT":
            if not ins:
                return None
            sb = ins[0].get("size")
            return ((1 << (sb * 8)) - 1) if sb else None
        if oc in ("PTRADD", "PTRSUB"):
            return signed_max
        if oc in ("CAST", "COPY"):
            if not ins:
                return None
            inner = rec(input_vn(ins[0]), depth + 1)
            if inner is not None:
                return inner
            io = func.def_op(input_vn(ins[0]))
            if io is not None and io.get("op") in ("PTRADD", "PTRSUB"):
                return signed_max
            return None
        if oc == "INT_AND":
            for di in ins:
                cc = input_const(di)
                if cc is not None and 0 <= cc <= signed_max:
                    return cc
            return None
        if oc == "INT_OR":
            parts = []
            for di in ins:
                cc = input_const(di)
                if cc is not None:
                    parts.append(cc)
                else:
                    r = rec(input_vn(di), depth + 1)
                    if r is None:
                        return None
                    parts.append(r)
            m = 0
            for p in parts:
                m |= (1 << p.bit_length()) - 1
            return m if m <= signed_max else None
        if oc == "INT_LEFT":
            if len(ins) < 2:
                return None
            c = input_const(ins[1])
            b = input_const(ins[0]) if "const" in ins[0] else rec(input_vn(ins[0]), depth + 1)
            if c is None or b is None:
                return None
            r = b << c
            return r if r <= signed_max else None
        if oc in ("INT_RIGHT", "INT_SRIGHT"):
            if not ins:
                return None
            return rec(input_vn(ins[0]), depth + 1)
        if oc == "MULTIEQUAL":
            best = 0
            for di in ins:
                if "const" in di:
                    best = max(best, di.get("const", 0))
                    continue
                r = rec(input_vn(di), depth + 1)
                if r is None:
                    return None
                best = max(best, r)
            return best
        if oc == "INT_ADD":
            tot = 0
            for di in ins:
                cc = input_const(di)
                if cc is not None:
                    tot += cc
                    continue
                r = rec(input_vn(di), depth + 1)
                if r is None:
                    return None
                tot += r
            return tot if 0 <= tot <= signed_max else None
        return None

    return rec(vn_id, 0)


def length_operand_bound(func, cmp_op, len_idx, width, dom=None):
    """Upper bound on the compare's length operand, or ``None`` (see
    :func:`value_upper_bound`). ``None`` when no tightening below the full
    bitvector range is provable.

    When ``dom`` is supplied, a search-function pointer difference
    (``strchr(h, c) - h``) with a dominating NULL check is recognised as
    provably non-negative (top bit 0), suppressing the signed-wrap artifact."""
    ci = cmp_op.get("inputs", [])
    len_vn = input_vn(ci[len_idx]) if len_idx < len(ci) else None
    if len_vn is None:
        return None
    ub = value_upper_bound(func, len_vn, width)
    if ub is not None and ub < (1 << width) - 1:
        return ub
    if dom is not None:
        from .ptr_bounds import pointer_diff_nonneg

        gblk = func.block_of_seq.get(cmp_op.get("seq"))
        if pointer_diff_nonneg(func, len_vn, dom, gblk):
            return (1 << (width - 1)) - 1
    return None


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
