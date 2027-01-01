"""Integer overflow in allocation size detection (CWE-190).

Finds allocator calls where the size argument contains an unchecked
multiplication or addition that can wrap the bitvector width, producing an
undersized buffer.  For each candidate, Z3 proves that an input exists which
causes the wrap AND any dominating guard is insufficient to prevent it.

This is a function-level pass: it runs once per function from the checker
dispatch in ``detect_in_func``, independent of the per-sink capacity pipeline.
"""

import logging
import math

from z3 import UGT, BitVec, BitVecVal, Not, Optimize, unknown, unsat

from ..analysis.allocs import ALLOC_SPECS, SKIP_ALLOCATORS, _is_allocator
from ..analysis.dataflow import TRANSPARENT_OPS
from ..ir.cfg import Dominators
from ..ir.model import input_const, input_vn
from .helpers import build_branches, build_len_idx_map, determine_polarity, make_slice_cache
from .int_overflow_prove import _prove_wrap, build_candidate
from .operand_bounds import operand_upper_bound
from .solver import _build_condition, compare_ops

log = logging.getLogger(__name__)

_ARITH_OPS = {"INT_MULT", "INT_ADD", "INT_LEFT", "INT_SUB"}
_MAX_TRACE = 16


def _trace_arith(func, vn_id, depth=0):
    """Walk backward through transparent ops to find wrapping arithmetic."""
    if vn_id is None or depth > _MAX_TRACE:
        return None, None
    dop = func.def_op(vn_id)
    if dop is None:
        return None, None
    opcode = dop.get("op")
    if opcode in _ARITH_OPS:
        if opcode == "INT_ADD":
            inps = dop.get("inputs", [])
            if len(inps) >= 2 and input_const(inps[0]) is None and input_const(inps[1]) is None:
                for i in inps:
                    h, hv = _trace_arith(func, input_vn(i), depth + 1)
                    if h is not None and h.get("op") != "INT_ADD":
                        return h, hv
        return dop, vn_id
    if opcode in TRANSPARENT_OPS:
        dinputs = dop.get("inputs", [])
        if dinputs:
            return _trace_arith(func, input_vn(dinputs[0]), depth + 1)
    return None, None


def _extract_operands(func, arith_op):
    """Split an arithmetic op into operand info.

    Returns one of:
    - ``(var_vn, const_val, None, kind)`` — one constant, one variable
    - ``(var_vn1, None, var_vn2, kind)`` — both variable (multiplication or addition)
    - ``None`` — both constant or degenerate
    """
    opcode = arith_op.get("op")
    inputs = arith_op.get("inputs", [])
    if len(inputs) < 2:
        return None

    c0 = input_const(inputs[0])
    c1 = input_const(inputs[1])
    v0 = input_vn(inputs[0])
    v1 = input_vn(inputs[1])

    if c0 is not None and c1 is not None:
        return None

    # Both variable — multiplication or addition.
    if c0 is None and c1 is None:
        if opcode not in {"INT_MULT", "INT_ADD"} or v0 is None or v1 is None:
            return None
        return v0, None, v1, opcode

    if c0 is not None:
        const_val, var_vn = c0, v1
    else:
        const_val, var_vn = c1, v0

    if var_vn is None:
        return None

    if opcode == "INT_SUB":
        # INT_SUB(var, const): Ghidra normalizes x + 0xFFFFF000 to
        # INT_SUB(x, 0x1000). Convert to equivalent INT_ADD addend.
        if c1 is None or c1 == 0:
            return None
        var_vn = v0
        if var_vn is None:
            return None
        var_width = inputs[0].get("size", 4) * 8
        full = 1 << var_width
        const_val = (full - c1) & (full - 1)
        if const_val == 0 or const_val > full - 256:
            return None
        return var_vn, const_val, None, "INT_ADD"

    if opcode == "INT_LEFT":
        # INT_LEFT(value, amount): only ``var-value << const-amount`` is a
        # fixed power-of-two multiplier (== var * 2^amount).  When the shift
        # AMOUNT (inputs[1]) is the variable (``const << var``), const_val here
        # is the shifted *value*, not the amount, so ``1 << const_val`` would
        # compute a nonsense multiplier — skip that case.
        if c1 is None:
            return None
        # inputs[0] is the shifted value varnode; its width bounds the result.
        var_width = inputs[0].get("size", 4) * 8
        # Reject shifts >= bitvector width: pcode yields 0 (not a wrap),
        # and huge const_val (e.g. 2^31) would hang on ``1 << const_val``.
        if const_val >= var_width:
            return None
        const_val = 1 << const_val

    if opcode in {"INT_MULT", "INT_LEFT"} and const_val <= 1:
        return None
    if opcode == "INT_ADD":
        if const_val == 0:
            return None
        const_width = (inputs[0] if c0 is not None else inputs[1]).get("size", 4) * 8
        full = 1 << const_width
        if const_val > full - 256:
            return None

    kind = "INT_MULT" if opcode == "INT_LEFT" else opcode
    return var_vn, const_val, None, kind


def _find_alloc_with_arith(func):
    """Find allocator calls whose size involves variable arithmetic.

    Returns a list of info dicts with keys: ``callee``, ``seq``, ``addr``,
    ``arith_op``, ``var_vn``, ``const_factor``, ``arith_kind``, ``width``.
    """
    results = []
    for call in func.calls:
        callee = call.get("callee") or ""
        if not _is_allocator(callee) or callee in SKIP_ALLOCATORS:
            continue
        args = call.get("args", [])
        spec = ALLOC_SPECS.get(callee)
        op = func.op(call["seq"])
        addr = op.get("addr", "0") if op else "0"

        # Shape B: product allocator with variable count or size.
        if spec and "count" in spec:
            ci, si = spec["count"], spec["size"]
            count_c = input_const(args[ci]) if ci < len(args) else None
            size_c = input_const(args[si]) if si < len(args) else None
            count_vn = input_vn(args[ci]) if ci < len(args) else None
            size_vn = input_vn(args[si]) if si < len(args) else None
            if count_c is not None and size_c is not None:
                continue
            if count_c is None and size_c is None:
                continue
            if count_c is not None:
                const_factor, var_vn = count_c, size_vn
            else:
                const_factor, var_vn = size_c, count_vn
            if var_vn is None or const_factor is None or const_factor <= 1:
                continue
            vn_size = func.varnode_size(var_vn)
            if vn_size is None:
                continue
            width = vn_size * 8
            results.append(
                {
                    "callee": callee,
                    "seq": call["seq"],
                    "addr": addr,
                    "arith_op": None,
                    "size_vn": var_vn,
                    "var_vn": var_vn,
                    "var_vn2": None,
                    "const_factor": const_factor,
                    "arith_kind": "INT_MULT",
                    "width": width,
                }
            )
            continue

        # Shape A: single-arg allocator, trace size arg for arithmetic.
        size_idx = spec["size"] if spec else 0
        if size_idx >= len(args):
            continue
        size_vn = input_vn(args[size_idx])
        if size_vn is None:
            continue
        arith_op, _arith_vn = _trace_arith(func, size_vn)
        if arith_op is None:
            continue
        extracted = _extract_operands(func, arith_op)
        if extracted is None:
            continue
        var_vn, const_factor, var_vn2, arith_kind = extracted
        vn_size = func.varnode_size(var_vn)
        if vn_size is None:
            continue
        width = vn_size * 8
        results.append(
            {
                "callee": callee,
                "seq": call["seq"],
                "addr": addr,
                "arith_op": arith_op,
                "size_vn": size_vn,
                "var_vn": var_vn,
                "var_vn2": var_vn2,
                "const_factor": const_factor,
                "arith_kind": arith_kind,
                "width": width,
            }
        )
    return results


def _guard_prevents_wrap(func, info, dom, branches, cmp_list, sliced):
    """Check if any dominating guard prevents the variable(s) from wrapping."""
    alloc_block = func.block_of_seq.get(info["seq"])
    if alloc_block is None:
        return False
    width = info["width"]
    const_factor = info["const_factor"]
    var_vn2 = info.get("var_vn2")

    if const_factor is not None:
        safe_max = (
            ((1 << width) - 1) // const_factor
            if info["arith_kind"] == "INT_MULT"
            else ((1 << width) - const_factor - 1) & ((1 << width) - 1)
        )
        return _check_guard_on_var(
            func, info["var_vn"], safe_max, width, alloc_block, dom, branches, cmp_list, sliced
        )

    if info["arith_kind"] == "INT_MULT":
        safe_max = math.isqrt((1 << width) - 1)
        a_guarded = _check_guard_on_var(
            func, info["var_vn"], safe_max, width, alloc_block, dom, branches, cmp_list, sliced
        )
        b_guarded = _check_guard_on_var(
            func, var_vn2, safe_max, width, alloc_block, dom, branches, cmp_list, sliced
        )
        return a_guarded and b_guarded

    # INT_ADD: both operands must be bounded so their sum cannot wrap.
    half_max = (1 << (width - 1)) - 1
    a_guarded = _check_guard_on_var(
        func, info["var_vn"], half_max, width, alloc_block, dom, branches, cmp_list, sliced
    )
    b_guarded = _check_guard_on_var(
        func, var_vn2, half_max, width, alloc_block, dom, branches, cmp_list, sliced
    )
    return a_guarded and b_guarded


def _check_guard_on_var(
    func, var_vn, safe_max, width, alloc_block, dom, branches, cmp_list, sliced
):
    """Check if any dominating guard bounds *var_vn* at or below *safe_max*."""
    var_slice = sliced(var_vn)
    if var_slice is None:
        return False  # slice too large — can't prove guarded

    for cbr_block, false_block, true_block, cond_vn in branches:
        if not dom.dominates(cbr_block, alloc_block):
            continue
        cond_slice = sliced(cond_vn)
        if cond_slice is None:
            continue
        if not (var_slice & cond_slice):
            continue
        sink_on_true = determine_polarity(dom, true_block, false_block, [alloc_block])
        if sink_on_true is None:
            continue

        lid = build_len_idx_map(cmp_list, cond_slice, var_slice, sliced=sliced)
        for seq, li in lid:
            len_idx_map = {(seq, li): True}
            factor_bv = BitVec("factor", width)
            cond_expr = _build_condition(func, cond_vn, 0, width, factor_bv, len_idx_map, set())
            if cond_expr is None:
                continue
            branch_expr = cond_expr if sink_on_true else Not(cond_expr)

            opt = Optimize()
            opt.set("timeout", 10000)
            opt.add(branch_expr)
            opt.add(UGT(factor_bv, BitVecVal(safe_max, width)))
            res = opt.check()
            if res == unsat:
                return True
            if res == unknown:
                # Z3 timed out / gave up (10s cap). Treat as guarded and
                # suppress — the conservative direction, consistent with
                # ``_prove_wrap`` which drops on timeout. Reporting here would
                # mean flagging a possibly-bounded malloc(n*k) as a bug (FP).
                log.debug(
                    "int-overflow guard check inconclusive (timeout); treating var as guarded"
                )
                return True
    return False


def check_int_overflow(func, dom=None, caller_ctx=None) -> list[dict]:
    """Detect integer overflow in allocation sizes.

    Returns a list of candidate dicts, or an empty list.
    """
    alloc_infos = _find_alloc_with_arith(func)
    if not alloc_infos:
        return []

    if dom is None:
        log.warning("dom not provided, noreturn blocks not modeled")
        dom = Dominators(func)
    cmp_list = compare_ops(func)
    branches = build_branches(func)
    sliced = make_slice_cache(func)

    candidates = []
    for info in alloc_infos:
        w = info["width"]
        proof = _prove_wrap(info["arith_kind"], info["const_factor"], w)
        if proof is None:
            continue
        # Walk the full arithmetic tree from the allocator's size arg.  If every
        # leaf is bounded (strlen of a known-capacity buffer, constant, zext,
        # masked value) and the combined bound is below 2^width, the wrap is
        # physically impossible regardless of what Z3 says about the type range.
        size_bound = operand_upper_bound(func, info["size_vn"], w, caller_ctx=caller_ctx)
        if size_bound is not None and size_bound < (1 << w):
            log.debug(
                "operand bound %d < 2^%d suppresses %s/%s",
                size_bound,
                w,
                func.name,
                info["callee"],
            )
            continue
        if branches and cmp_list:
            if _guard_prevents_wrap(func, info, dom, branches, cmp_list, sliced):
                continue
        candidates.append(build_candidate(func, info, proof))
    return candidates
