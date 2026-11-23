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

from z3 import UGT, ULE, ULT, And, BitVec, BitVecVal, Not, Optimize, Or, Solver, sat

from ..analysis.checkers import Checker
from ..ir.model import input_const, input_vn, op_output_vn

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Pre-filter constants (unchanged from guards.py)
# ---------------------------------------------------------------------------

SIGNED_CMP = {"INT_SLESS", "INT_SLESSEQUAL"}
UNSIGNED_CMP = {"INT_LESS", "INT_LESSEQUAL"}
COMPARE_OPS = SIGNED_CMP | UNSIGNED_CMP
LE_OPS = {"INT_LESSEQUAL", "INT_SLESSEQUAL"}

GUARD_MIN = 16
GUARD_MAX = 0x1000000
BITMASK_FLOOR = 0xFFF00000

# Ops transparent to the condition walk (value passes through unchanged).
_TRANSPARENT = {"COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE"}

_MAX_WALK = 64

_BOUND_ARITH = {"INT_ADD", "INT_SUB", "INT_MULT", "INT_LEFT", "INT_RIGHT"} | COMPARE_OPS


def plausible_guard(value):
    """True when ``value`` looks like a size bound, not a bitmask or flag."""
    return GUARD_MIN <= value <= GUARD_MAX and value < BITMASK_FLOOR


# ---------------------------------------------------------------------------
# Condition-tree → Z3 boolean expression
# ---------------------------------------------------------------------------


def _build_condition(func, vn_id, depth, width, len_bv, len_idx_map, seen):
    """Walk the condition varnode's def-chain and build a Z3 boolean expression.

    ``len_bv`` is the free BitVec for the length.  ``len_idx_map`` maps
    ``(compare_seq, operand_index)`` → True when that operand is the length
    (filled by the caller from slice intersection).  When a compare's length
    operand is encountered it becomes ``len_bv``; the other (bound) operand
    becomes a ``BitVecVal`` from its constant (or the expression is skipped if
    no constant is available).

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

    # --- compare → Z3 bitvector comparison --------------------------------
    if oc in COMPARE_OPS:
        seq = op["seq"]
        if len(inputs) < 2:
            return None
        # Determine which side is the length (from the caller's slice test).
        is_len_0 = len_idx_map.get((seq, 0), False)
        is_len_1 = len_idx_map.get((seq, 1), False)
        if is_len_0 == is_len_1:
            return None  # ambiguous or no length operand
        li = 0 if is_len_0 else 1
        bi = 1 - li
        # Bound must be a recoverable constant.
        bound_val = _bound_operand_const(func, op, bi)
        if bound_val is None or not plausible_guard(bound_val):
            return None
        bound_bv = BitVecVal(bound_val, width)
        # Encode the comparison with Z3 semantics.
        return _z3_compare(oc, li, len_bv, bound_bv)

    # --- BOOL_NEGATE → Not(...) -------------------------------------------
    if oc == "BOOL_NEGATE" and inputs:
        inner = _build_condition(
            func, input_vn(inputs[0]), depth + 1, width, len_bv, len_idx_map, seen
        )
        return Not(inner) if inner is not None else None

    # --- transparent ops → pass through -----------------------------------
    if oc in _TRANSPARENT and inputs:
        return _build_condition(
            func, input_vn(inputs[0]), depth + 1, width, len_bv, len_idx_map, seen
        )

    # --- AND / OR → And(...) / Or(...) ------------------------------------
    if oc in {"INT_AND", "BOOL_AND", "INT_OR", "BOOL_OR"}:
        parts = []
        for sub in inputs:
            sv = input_vn(sub)
            if sv is None:
                continue
            expr = _build_condition(func, sv, depth + 1, width, len_bv, len_idx_map, seen)
            if expr is not None:
                parts.append(expr)
        if not parts:
            return None
        if len(parts) == 1:
            return parts[0]
        if oc in {"INT_AND", "BOOL_AND"}:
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


def _bound_operand_const(func, cmp_op, bound_idx):
    """Constant on the bound operand (the non-length side).

    Checks the direct input first; if it's a varnode, walks one level of
    value-arithmetic to find a constant (same harvest depth as before, keeping
    the solver query fast).
    """
    inputs = cmp_op.get("inputs", [])
    if bound_idx >= len(inputs):
        return None
    inp = inputs[bound_idx]
    direct = input_const(inp)
    if direct is not None:
        return direct
    # One-level walk: the operand is a varnode → check its defining op.
    vn_id = input_vn(inp)
    if vn_id is None:
        return None
    dop = func.def_op(vn_id)
    if dop is None:
        return None
    if dop.get("op") not in _BOUND_ARITH:
        return None
    consts = []
    for sub in dop.get("inputs", []):
        c = input_const(sub)
        if c is not None and plausible_guard(c):
            consts.append(c)
    return max(consts) if consts else None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def compare_ops(func):
    """All compare ops in a function (pre-filter, computed once per func)."""
    return [op for op in func.ops if op.get("op") in COMPARE_OPS]


def check_guard_overflow(
    func, cmp_op, len_idx, cond_vn, sink_on_true, capacity, width_bits, len_idx_map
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
    cap_bv = BitVecVal(capacity, width)

    # Early check: if the compare's bound operand has no recoverable constant,
    # or has a constant below the capacity (a lower-bound / protocol check, not
    # a size guard), the guard provides no evidence of an upper bound.
    bound_idx = 1 - len_idx
    cmp_inputs = cmp_op.get("inputs", [])
    if bound_idx < len(cmp_inputs):
        bound_val = _bound_operand_const(func, cmp_op, bound_idx)
        if bound_val is None:
            return "no_upper_bound"
        if not plausible_guard(bound_val) and bound_val < capacity:
            return "no_upper_bound"

    # Build the condition expression from the branch's condition varnode.
    seen = set()
    cond_expr = _build_condition(func, cond_vn, 0, width, len_bv, len_idx_map, seen)
    if cond_expr is None:
        return None

    s = Solver()
    # Assert the branch edge.
    if sink_on_true:
        s.add(cond_expr)
    else:
        s.add(Not(cond_expr))
    # Assert overflow (always unsigned — memcpy length is size_t).
    s.add(UGT(len_bv, cap_bv))

    if s.check() != sat:
        log.debug("guard check unsat for capacity=%d width=%d", capacity, width_bits)
        return None

    witness = s.model()[len_bv].as_long()

    # Find the TRUE maximum length the guard admits (let Z3 compute it —
    # no truth table). We use Optimize to maximize the unsigned length under
    # the guard constraint alone (without the overflow assertion, since we
    # want the guard's own ceiling, not just one witness).
    opt = Optimize()
    if sink_on_true:
        opt.add(cond_expr)
    else:
        opt.add(Not(cond_expr))
    opt.maximize(len_bv)
    max_len = None
    if opt.check() == sat:
        max_len = opt.model()[len_bv].as_long()

    # Extract reporting fields from the compare op.
    opcode = cmp_op.get("op")
    signed = opcode in SIGNED_CMP

    bound_val = _bound_operand_const(func, cmp_op, 1 - len_idx)
    if bound_val is None:
        bound_val = witness  # best-effort

    # Signed guards still have a ceiling (signed max) despite wrapping.
    bv_max = (1 << width) - 1
    if max_len is None:
        return None
    if max_len >= bv_max and not signed:
        return "no_upper_bound"

    inclusive = max_len == bound_val

    return {
        "guard_const": bound_val,
        "max_len": max_len,
        "signed": signed,
        "inclusive": inclusive,
        "witness": witness,
        "cmp_op": opcode,
    }


# ---------------------------------------------------------------------------
# Checker class
# ---------------------------------------------------------------------------


class SolverGuardChecker(Checker):
    """Z3-based: a guard exists but admits more bytes than the buffer holds."""

    def check(self, ctx):
        out = []
        mult = ctx.length_multiplier
        effective_cap = ctx.capacity // mult if mult > 1 else ctx.capacity
        for cbr_block, false_block, true_block, cond_vn in ctx.branches:
            if not ctx.dom.dominates(cbr_block, ctx.sink_block):
                continue
            if ctx.dom.dominates(true_block, ctx.sink_block):
                sink_on_true = True
            elif ctx.dom.dominates(false_block, ctx.sink_block):
                sink_on_true = False
            else:
                continue

            guard_vns = ctx.sliced(cond_vn)
            len_idx_map = {}
            best = None
            for cmp_op in ctx.compare_list:
                if op_output_vn(cmp_op) not in guard_vns:
                    continue
                cmp_inputs = cmp_op.get("inputs", [])
                if len(cmp_inputs) < 2:
                    continue
                in0 = input_vn(cmp_inputs[0])
                in1 = input_vn(cmp_inputs[1])
                hit0 = bool(ctx.sliced([in0]) & ctx.len_vns) if in0 else False
                hit1 = bool(ctx.sliced([in1]) & ctx.len_vns) if in1 else False
                if hit0 == hit1:
                    continue
                li = 0 if hit0 else 1
                len_idx_map[(cmp_op["seq"], li)] = True
                result = check_guard_overflow(
                    ctx.func,
                    cmp_op,
                    li,
                    cond_vn,
                    sink_on_true,
                    effective_cap,
                    ctx.width_bytes * 8,
                    len_idx_map,
                )
                if result == "no_upper_bound":
                    continue
                if result is None:
                    ctx.solver_found_upper_bound = True
                    continue
                ctx.solver_found_upper_bound = True
                if mult > 1:
                    result["max_len"] = result["max_len"] * mult
                    result["witness"] = result["witness"] * mult
                cand = _solver_candidate(ctx, cmp_op, result)
                if best is None or cand["gap"] > best["gap"]:
                    best = cand
            if best is not None:
                out.append(best)
        return out


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


def _solver_candidate(ctx, cmp_op, result):
    guard_const = result["guard_const"]
    max_len = result["max_len"]
    signed = result["signed"]
    inclusive = result["inclusive"]
    return {
        "function": ctx.func.name,
        "alloc_size": ctx.capacity,
        "alloc_hex": hex(ctx.capacity),
        "guard_const": guard_const,
        "guard_hex": hex(guard_const),
        "gap": max_len - ctx.capacity,
        "alloc_line": ctx.alloc_line,
        "guard_line": _addr_int(cmp_op.get("addr")),
        "alloc_call": ctx.cap_detail,
        "guard_check": (
            f"{cmp_op['op']} bound {hex(guard_const)} "
            f"{'<=' if inclusive else '<'} capacity {hex(ctx.capacity)}"
        ),
        "file": ctx.func.path,
        "func_addr_hex": hex(_addr_int(ctx.func.entry)),
        "sink": ctx.sink.callee,
        "sink_addr": _addr_int(ctx.func.op(ctx.sink.seq).get("addr")),
        "cmp_op": result["cmp_op"],
        "signed": signed,
        "inclusive": inclusive,
        "width_bits": ctx.width_bytes * 8,
        "capacity_source": ctx.cap_source,
        "capacity_confidence": ctx.cap_conf,
        "guard_type": "wrong_bound",
        "z3_status": "sat",
        "z3_witness": result["witness"],
    }
