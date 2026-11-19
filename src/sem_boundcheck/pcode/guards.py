"""Guard analysis: which compare bounds a length, in which direction.

A bounds guard is a ``CBRANCH`` on a comparison. Linking it to a sink's length
is not enough: we must know (a) which operand of the compare the length flows
into, (b) which constant is the *bound* (the other operand), and (c) whether the
sink runs when the comparison is true or false. Getting any of these wrong turns
a lower-bound check (``len >= MIN``) or a ``return``-early guard
(``if (n > cap) return``) into a fabricated overflow.

This module owns the pure reasoning; :mod:`detector` owns the slicing/cache and
feeds per-operand varnode sets in.
"""

from .model import input_const, input_vn, op_output_vn

SIGNED_CMP = {"INT_SLESS", "INT_SLESSEQUAL"}
UNSIGNED_CMP = {"INT_LESS", "INT_LESSEQUAL"}
COMPARE_OPS = SIGNED_CMP | UNSIGNED_CMP
LE_OPS = {"INT_LESSEQUAL", "INT_SLESSEQUAL"}

# Value-arithmetic ops whose constant inputs are genuine magnitudes (a real
# comparison bound is added/subtracted/shifted into a compare operand, e.g.
# ``INT_ADD(len, 0x92a)``). We harvest a bound constant only from these.
ARITH_OPS = {
    "INT_ADD",
    "INT_SUB",
    "INT_MULT",
    "INT_LEFT",
    "INT_RIGHT",
} | COMPARE_OPS

# Boundaries the bound-constant walk does not cross: memory, calls, pointer
# arithmetic. Address immediates (COPY of a code/data pointer) and struct-field
# offsets live beyond these and must not be mistaken for a bound.
GUARD_OPAQUE = {"LOAD", "STORE", "CALL", "CALLIND", "PTRADD", "PTRSUB"}

# Ops transparent to the condition walk (value passes through unchanged).
_TRANSPARENT = {"COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE"}
_AND = {"INT_AND", "BOOL_AND"}
_OR = {"INT_OR", "BOOL_OR"}

GUARD_MIN = 16
GUARD_MAX = 0x1000000
BITMASK_FLOOR = 0xFFF00000

_MAX_WALK = 64


def plausible_guard(value):
    return GUARD_MIN <= value <= GUARD_MAX and value < BITMASK_FLOOR


def compare_ops(func):
    """All compare ops in a function (computed once, filtered by caller)."""
    return [op for op in func.ops if op.get("op") in COMPARE_OPS]


def bound_const(func, cmp_op, bound_idx):
    """Largest plausible bounding constant on one operand of a compare.

    Harvests only from the ``bound_idx`` operand (the side that is NOT the
    length), so an addend on the length side can never be mistaken for the
    bound. Walks that operand's def-chain, stopping at memory/call/pointer
    boundaries and taking a constant only when it feeds value-arithmetic.
    """
    inputs = cmp_op.get("inputs", [])
    if bound_idx >= len(inputs):
        return None

    consts = set()
    inp = inputs[bound_idx]
    direct = input_const(inp)
    if direct is not None:
        consts.add(direct)

    start_vn = input_vn(inp)
    seen = set()
    stack = [start_vn] if start_vn is not None else []
    while stack:
        vn = stack.pop()
        if vn in seen:
            continue
        seen.add(vn)
        op = func.def_op(vn)
        if op is None or op.get("op") in GUARD_OPAQUE:
            continue
        harvest = op.get("op") in ARITH_OPS
        for sub in op.get("inputs", []):
            c = input_const(sub)
            if c is not None:
                if harvest:
                    consts.add(c)
                continue
            iv = input_vn(sub)
            if iv is not None and iv not in seen:
                stack.append(iv)

    plausible = [c for c in consts if plausible_guard(c)]
    return max(plausible) if plausible else None


def condition_compares(func, cond_vn, sink_on_true):
    """Compares the sink path definitely constrains, each with its required truth.

    Walks the branch condition from ``cond_vn``. ``sink_on_true`` is whether the
    sink executes when the branch condition is true. Returns a list of
    ``(compare_op, required_true)`` where ``required_true`` is whether that
    comparison must hold on the sink path. Propagates through:

    * a bare comparison -> ``(cmp, sink_on_true)``;
    * ``BOOL_NEGATE`` -> recurse with the sense flipped;
    * transparent copies/casts -> recurse unchanged;
    * ``AND`` when the wanted sense is true (both conjuncts hold) and ``OR`` when
      the wanted sense is false (both disjuncts fail).

    Anything it cannot prove (``OR`` on the true side, ``AND`` on the false side,
    a phi, an unknown op) contributes nothing — conservative, never a guess.
    """
    out = []
    seen = set()

    def walk(vn, want_true, depth):
        if vn is None or depth > _MAX_WALK or (vn, want_true) in seen:
            return
        seen.add((vn, want_true))
        op = func.def_op(vn)
        if op is None:
            return
        oc = op.get("op")
        if oc in COMPARE_OPS:
            out.append((op, want_true))
            return
        inputs = op.get("inputs", [])
        if oc == "BOOL_NEGATE" and inputs:
            walk(input_vn(inputs[0]), not want_true, depth + 1)
            return
        if oc in _TRANSPARENT and inputs:
            walk(input_vn(inputs[0]), want_true, depth + 1)
            return
        if (oc in _AND and want_true) or (oc in _OR and not want_true):
            for sub in inputs:
                walk(input_vn(sub), want_true, depth + 1)
            return
        # OR on the true side / AND on the false side / phi / unknown: the sink
        # path does not pin any single comparison here. Contribute nothing.

    walk(cond_vn, sink_on_true, 0)
    return out


def resolve_max_len(cmp_op, len_idx, sink_on_cmp_true, bound):
    """Maximum length the guard admits, or None if it is not an upper bound.

    ``len_idx`` is the compare operand (0 or 1) the length flows into;
    ``sink_on_cmp_true`` is whether the sink runs when this comparison is true.
    Returns ``(max_len, signed, inclusive)`` where ``inclusive`` is the effective
    ``<=`` vs ``<`` after any sense flip (for the verifier), or None when the
    constrained relation bounds the length from below (no overflow possible).
    """
    is_le = cmp_op.get("op") in LE_OPS
    if len_idx == 0:
        # compare reads ``len R bound``.
        if not sink_on_cmp_true:
            return None  # sink path is NOT(len R bound) -> lower bound
        inclusive = is_le
    else:
        # compare reads ``bound R len``.
        if sink_on_cmp_true:
            return None  # bound R len -> lower bound on len
        inclusive = not is_le  # NOT(bound < len) == len <= bound, etc.
    max_len = bound if inclusive else bound - 1
    signed = cmp_op.get("op") in SIGNED_CMP
    return (max_len, signed, inclusive)


def compares_on_condition(compare_list, guard_vns, func, cond_vn, sink_on_true):
    """(compare_op, required_true) pairs whose output is in the condition slice.

    Restricts :func:`condition_compares` to compares actually reachable in the
    sliced condition (``guard_vns``) — a cheap guard against a stray op.
    """
    constrained = condition_compares(func, cond_vn, sink_on_true)
    return [(op, t) for (op, t) in constrained if op_output_vn(op) in guard_vns]
