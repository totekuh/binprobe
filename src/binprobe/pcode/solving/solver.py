"""Z3 solver-based guard reasoning.

Replaces the hand-rolled truth tables that formerly lived in ``guards.py``.
Instead of manually determining which comparison operand is the length, whether
the guard is an upper or lower bound, and what the admitted maximum is, we encode
each dominating branch's compare as a Z3 bitvector expression and ask:

    does a length L exist such that L passes the guard AND L > capacity?

Z3 natively understands ``<=`` on bitvectors, negation, AND/OR — it figures out
direction, polarity, and feasibility from the comparison semantics.  A lower-bound
guard returns unsat automatically (no truth table needed).  Signed-wrap (a negative
length passing a signed guard yet reading as a huge ``size_t`` copy) is modelled
correctly because the guard constraint uses signed comparison operators while the
overflow constraint is always unsigned.
"""

import logging

from z3 import ULE, ULT, And, BitVec, BitVecVal, Not, Optimize, Or, sat, unsat

from ..analysis.dataflow import TRANSPARENT_OPS
from ..ir.model import input_vn
from .bounds import (
    ALL_COMPARE_OPS,
    COMPARE_OPS,
    LE_OPS,
    SIGNED_CMP,
    bound_operand_const,
    length_operand_bound,
    partial_bound_const,
    plausible_guard,
)

log = logging.getLogger(__name__)

_MAX_WALK = 64


# ---------------------------------------------------------------------------
# Condition-tree → Z3 boolean expression
# ---------------------------------------------------------------------------


_sym_counter = 0


def _next_sym(prefix, width):
    global _sym_counter
    _sym_counter += 1
    return BitVec(f"{prefix}_{_sym_counter}", width)


def _build_condition(
    func,
    vn_id,
    depth,
    width,
    len_bv,
    len_idx_map,
    seen,
    symbolic=False,
    resolve_callee=None,
    pol=True,
    conservative_keep=False,
    resolve_param=None,
):
    """Walk the condition varnode's def-chain and build a Z3 boolean expression.

    ``len_bv`` is the free BitVec for the length.  ``len_idx_map`` maps
    ``(compare_seq, operand_index)`` → True when that operand is the length
    (filled by the caller from slice intersection).  When a compare's length
    operand is encountered it becomes ``len_bv``; the other (bound) operand
    becomes a ``BitVecVal`` from its constant (or the expression is skipped if
    no constant is available, unless ``symbolic=True`` in which case a fresh
    ``BitVec`` is used as a symbolic placeholder).

    ``conservative_keep`` controls how an un-encodable child of a boolean node
    is handled, and is the soundness fix for :func:`path_verify.verify_path`.

    When ``False`` (the default, used by the maximize-based guard checker and
    the int-overflow checker) a child that fails to encode is silently dropped
    and the remaining children are combined — the historical behavior.

    When ``True`` (set by ``verify_path``, whose SAT result decides whether a
    candidate survives) dropping a child is only allowed where it *widens* the
    feasible set.  ``pol`` is the polarity of this sub-tree (``True`` when its
    truth value is consumed positively, flipped by every ``BOOL_NEGATE``).  A
    drop is safe iff the node is an *effective conjunction* (``is_and == pol``:
    an AND in positive polarity, or an OR under negation via De Morgan) — there
    the omission merely weakens the constraint.  Dropping a disjunct, or a
    conjunct under negation, would *narrow* the feasible set and could flip a
    real SAT to UNSAT, dropping a true positive; in that case the whole node
    returns ``None`` so the branch is left unconstrained (conservative).

    Returns a Z3 ``BoolRef`` or ``None`` when the sub-tree cannot be encoded.
    """
    if vn_id is None or depth > _MAX_WALK or vn_id in seen:
        return None
    seen.add(vn_id)
    op = func.def_op(vn_id)
    if op is None:
        return None
    oc = op.get("op")
    inputs = op.get("inputs", [])

    cmp_set = ALL_COMPARE_OPS if symbolic else COMPARE_OPS
    if oc in cmp_set:
        seq = op["seq"]
        if len(inputs) < 2:
            return None
        is_len_0 = len_idx_map.get((seq, 0), False)
        is_len_1 = len_idx_map.get((seq, 1), False)
        if is_len_0 == is_len_1:
            return None
        li = 0 if is_len_0 else 1
        bi = 1 - li
        bound_val = bound_operand_const(
            func, op, bi, resolve_callee=resolve_callee, resolve_param=resolve_param
        )
        if bound_val is not None and plausible_guard(bound_val):
            # TODO: narrower-operand compares (bound/length varnode width <
            # len_bv's width) are modelled at the length width; a per-operand
            # uniform-width rework is deferred (too invasive for this pass).
            bound_bv = BitVecVal(bound_val, width)
        elif symbolic:
            bound_bv = _next_sym("bound", width)
        else:
            return None
        if oc == "INT_EQUAL":
            return len_bv == bound_bv
        if oc == "INT_NOTEQUAL":
            return len_bv != bound_bv
        return _z3_compare(oc, li, len_bv, bound_bv)

    if oc == "BOOL_NEGATE" and inputs:
        inner = _build_condition(
            func,
            input_vn(inputs[0]),
            depth + 1,
            width,
            len_bv,
            len_idx_map,
            seen,
            symbolic,
            resolve_callee,
            not pol,
            conservative_keep,
            resolve_param,
        )
        return Not(inner) if inner is not None else None

    if oc in TRANSPARENT_OPS and inputs:
        return _build_condition(
            func,
            input_vn(inputs[0]),
            depth + 1,
            width,
            len_bv,
            len_idx_map,
            seen,
            symbolic,
            resolve_callee,
            pol,
            conservative_keep,
            resolve_param,
        )

    if oc in {"INT_AND", "BOOL_AND", "INT_OR", "BOOL_OR"}:
        is_and = oc in {"INT_AND", "BOOL_AND"}
        parts = []
        dropped = False
        for sub in inputs:
            sv = input_vn(sub)
            if sv is None:
                dropped = True
                continue
            expr = _build_condition(
                func,
                sv,
                depth + 1,
                width,
                len_bv,
                len_idx_map,
                seen,
                symbolic,
                resolve_callee,
                pol,
                conservative_keep,
                resolve_param,
            )
            if expr is None:
                dropped = True
                continue
            parts.append(expr)
        if conservative_keep and dropped and is_and != pol:
            # Effective disjunction: dropping a child narrows the feasible set
            # (an OR in positive polarity, or an AND under negation). That could
            # flip a real SAT to UNSAT and drop a true positive, so treat the
            # whole node as unencodable → the branch is left unconstrained.
            return None
        if not parts:
            return None
        if len(parts) == 1:
            return parts[0]
        if is_and:
            return And(*parts)
        return Or(*parts)

    return None


def _z3_compare(opcode, len_idx, len_bv, bound_bv):
    """Encode one pcode compare as a Z3 boolean.

    ``len_idx`` says which operand position (0 or 1) is the length.
    """
    signed = opcode in SIGNED_CMP
    le = opcode in LE_OPS
    if len_idx == 0:
        # compare reads (length, bound)
        if signed:
            return len_bv <= bound_bv if le else len_bv < bound_bv
        return ULE(len_bv, bound_bv) if le else ULT(len_bv, bound_bv)
    else:
        # compare reads (bound, length)
        if signed:
            return bound_bv <= len_bv if le else bound_bv < len_bv
        return ULE(bound_bv, len_bv) if le else ULT(bound_bv, len_bv)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def compare_ops(func):
    """All compare ops in a function (pre-filter, computed once per func)."""
    return [op for op in func.ops if op.get("op") in COMPARE_OPS]


def check_guard_overflow(
    func,
    cmp_op,
    len_idx,
    cond_vn,
    sink_on_true,
    capacity,
    width_bits,
    len_idx_map,
    resolve_callee=None,
    resolve_param=None,
    dom=None,
):
    """Ask Z3 whether a length exists that passes the guard and overflows.

    Parameters
    ----------
    func : Func
        The pcode function model.
    cmp_op : dict
        The compare op dict (must be in COMPARE_OPS).
    len_idx : int
        Which operand of the compare (0 or 1) the length flows into.
    cond_vn : str
        The CBRANCH condition varnode id.
    sink_on_true : bool
        Whether the sink block is on the true edge of the CBRANCH.
    capacity : int
        The destination buffer's size in bytes.
    width_bits : int
        Bit width of the length operand.
    len_idx_map : dict
        ``{(compare_seq, operand_index): True}`` for every compare operand
        that the length slice intersects.  Used by the condition-tree builder
        to know which operand is the length in each sub-compare.

    Returns
    -------
    dict or None
        On sat: ``{"guard_const", "max_len", "signed", "inclusive", "witness",
        "cmp_op"}`` with the values needed for the candidate dict.
        On unsat (guard is tight enough or is a lower bound): ``None``.
    """
    width = width_bits
    len_bv = BitVec("length", width)

    # Early check: if the compare's bound operand has no recoverable constant,
    # or has a constant below the capacity (a lower-bound / protocol check, not
    # a size guard), the guard provides no evidence of an upper bound.
    #
    # Partial-bound fallback: when exact folding fails (bound involves a phi or
    # LOAD), extract the constant additive component.  If that partial constant
    # already exceeds capacity, the guard is provably insufficient — build a
    # direct Z3 constraint and return the mismatch.  If the partial constant is
    # plausible but <= capacity, acknowledge the guard (return None → sets
    # solver_found_upper_bound) rather than mis-labelling it "unguarded".
    bound_idx = 1 - len_idx
    cmp_inputs = cmp_op.get("inputs", [])
    _partial_used = False
    if bound_idx < len(cmp_inputs):
        bound_val = bound_operand_const(
            func, cmp_op, bound_idx, resolve_callee=resolve_callee, resolve_param=resolve_param
        )
        if bound_val is None:
            pval = partial_bound_const(func, cmp_op, bound_idx)
            if pval is not None and plausible_guard(pval):
                _partial_used = True
                bound_val = pval
            else:
                return "no_upper_bound"
        if not plausible_guard(bound_val) and bound_val < capacity:
            return "no_upper_bound"

    # Build the condition expression from the branch's condition varnode. The
    # maximize-based guard checker keeps the historical lenient drop behavior
    # (conservative_keep defaults False); only path_verify needs the strict
    # polarity-aware drop rules.
    #
    # When the bound was recovered via partial folding, _build_condition will
    # fail to encode the compare (it calls bound_operand_const which returns
    # None for the phi).  Build the Z3 constraint directly instead.
    if _partial_used:
        bound_bv = BitVecVal(bound_val, width)
        cond_expr = _z3_compare(cmp_op.get("op"), len_idx, len_bv, bound_bv)
    else:
        seen = set()
        cond_expr = _build_condition(
            func,
            cond_vn,
            0,
            width,
            len_bv,
            len_idx_map,
            seen,
            resolve_callee=resolve_callee,
            resolve_param=resolve_param,
        )
    if cond_expr is None:
        return None

    # Single Optimize call: maximize the length under the guard constraint
    # alone. The maximized value tells us both whether overflow is possible
    # (max_len > capacity) and the guard's true ceiling — replacing the
    # former separate Solver(sat) + Optimize(maximize) pair.
    opt = Optimize()
    opt.set("timeout", 10000)
    branch_expr = cond_expr if sink_on_true else Not(cond_expr)
    opt.add(branch_expr)
    # Constrain len_bv to a provably non-negative length's upper bound so the
    # signed-wrap bypass isn't reported where the length genuinely can't wrap.
    ub = length_operand_bound(func, cmp_op, len_idx, width, dom)
    if ub is not None:
        opt.add(ULE(len_bv, BitVecVal(ub, width)))
    opt.maximize(len_bv)

    result = opt.check()
    if result == unsat:
        log.debug("guard check unsat for capacity=%d width=%d", capacity, width_bits)
        return None
    if result != sat:
        # Z3 unknown/timeout → reuse the "no_upper_bound" sentinel (as for a
        # genuine lower-bound-only guard): conservative, biases toward firing.
        return "no_upper_bound"

    max_len = opt.model()[len_bv].as_long()

    if max_len <= capacity:
        log.debug("guard tight: max_len=%d <= capacity=%d", max_len, capacity)
        return None

    opcode = cmp_op.get("op")
    signed = opcode in SIGNED_CMP

    bound_val = bound_operand_const(
        func, cmp_op, 1 - len_idx, resolve_callee=resolve_callee, resolve_param=resolve_param
    )
    if bound_val is None:
        bound_val = partial_bound_const(func, cmp_op, 1 - len_idx)
    if bound_val is None:
        bound_val = max_len  # best-effort

    bv_max = (1 << width) - 1
    signed_max = (1 << (width - 1)) - 1
    if max_len >= bv_max and not signed:
        return "no_upper_bound"
    if signed and max_len == signed_max:
        return "no_upper_bound"

    inclusive = max_len == bound_val

    return {
        "guard_const": bound_val,
        "max_len": max_len,
        "signed": signed,
        "inclusive": inclusive,
        "witness": max_len,
        "cmp_op": opcode,
    }
