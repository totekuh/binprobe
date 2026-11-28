"""Integer overflow in allocation size detection (CWE-190).

Finds allocator calls where the size argument contains an unchecked
multiplication or addition that can wrap the bitvector width, producing an
undersized buffer.  For each candidate, Z3 proves that an input exists which
causes the wrap AND any dominating guard is insufficient to prevent it.

This is a function-level pass: it runs once per function from the checker
dispatch in ``detect_in_func``, independent of the per-sink capacity pipeline.
"""

import logging

from z3 import UGT, ULT, BitVec, BitVecVal, Not, Optimize, sat

from ..analysis.allocs import ALLOC_SPECS, KNOWN_ALLOCATORS, SKIP_ALLOCATORS
from ..ir.cfg import Dominators
from ..ir.model import input_const, input_vn, op_output_vn
from .helpers import addr_int, build_branches, make_slice_cache
from .solver import _build_condition, compare_ops

log = logging.getLogger(__name__)

WRAP_THRESHOLD = 256

_ARITH_OPS = {"INT_MULT", "INT_ADD", "INT_LEFT"}
_TRANSPARENT = {"COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE"}
_MAX_TRACE = 16


def _is_allocator(callee):
    return "alloc" in callee.lower() or callee in KNOWN_ALLOCATORS


def _trace_arith(func, vn_id, depth=0):
    """Walk backward through transparent ops to find arithmetic.

    Returns ``(arith_op_dict, arith_vn)`` where *arith_op_dict* is the
    INT_MULT/INT_ADD/INT_LEFT op and *arith_vn* is its output varnode, or
    ``(None, None)`` when no arithmetic is found within *_MAX_TRACE* steps.
    """
    if vn_id is None or depth > _MAX_TRACE:
        return None, None
    dop = func.def_op(vn_id)
    if dop is None:
        return None, None
    opcode = dop.get("op")
    if opcode in _ARITH_OPS:
        return dop, vn_id
    if opcode in _TRANSPARENT:
        dinputs = dop.get("inputs", [])
        if dinputs:
            return _trace_arith(func, input_vn(dinputs[0]), depth + 1)
    return None, None


def _extract_operands(func, arith_op):
    """Split an arithmetic op into operand info.

    Returns one of:
    - ``(var_vn, const_val, None, kind)`` — one constant, one variable
    - ``(var_vn1, None, var_vn2, kind)`` — both variable (multiplication only)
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

    # Both variable — only for multiplication.
    if c0 is None and c1 is None:
        if opcode != "INT_MULT" or v0 is None or v1 is None:
            return None
        return v0, None, v1, "INT_MULT"

    if c0 is not None:
        const_val, var_vn = c0, v1
    else:
        const_val, var_vn = c1, v0

    if var_vn is None:
        return None

    if opcode == "INT_LEFT":
        const_val = 1 << const_val

    if opcode in {"INT_MULT", "INT_LEFT"} and const_val <= 1:
        return None
    if opcode == "INT_ADD" and const_val == 0:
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
            width = (func.varnode_size(var_vn) or 4) * 8
            results.append(
                {
                    "callee": callee,
                    "seq": call["seq"],
                    "addr": addr,
                    "arith_op": None,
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
        width = (func.varnode_size(var_vn) or 4) * 8
        results.append(
            {
                "callee": callee,
                "seq": call["seq"],
                "addr": addr,
                "arith_op": arith_op,
                "var_vn": var_vn,
                "var_vn2": var_vn2,
                "const_factor": const_factor,
                "arith_kind": arith_kind,
                "width": width,
            }
        )
    return results


_BOTH_VAR_MIN = 256


def _prove_wrap(arith_kind, const_factor, width):
    """Z3: prove wrapping is possible, return witness or None."""
    if const_factor is None:
        return _prove_wrap_both_var(width)
    if arith_kind == "INT_MULT" and const_factor <= 1:
        return None
    if arith_kind == "INT_ADD" and const_factor == 0:
        return None

    factor = BitVec("factor", width)
    const_bv = BitVecVal(const_factor, width)
    threshold_bv = BitVecVal(WRAP_THRESHOLD, width)

    if arith_kind == "INT_MULT":
        wrapped = factor * const_bv
        safe_max = (1 << width) // const_factor
        overflow_cond = UGT(factor, BitVecVal(safe_max, width))
    else:
        wrapped = factor + const_bv
        wrap_floor = (1 << width) - const_factor
        overflow_cond = UGT(factor, BitVecVal(wrap_floor & ((1 << width) - 1), width))

    opt = Optimize()
    opt.add(ULT(wrapped, threshold_bv))
    opt.add(overflow_cond)
    opt.minimize(wrapped)

    if opt.check() != sat:
        return None
    m = opt.model()
    return {
        "witness_input": m[factor].as_long(),
        "wrapped_size": m.eval(wrapped).as_long(),
    }


def _prove_wrap_both_var(width):
    """Z3: prove two variable operands can multiply to wrap."""
    a = BitVec("a", width)
    b = BitVec("b", width)
    wrapped = a * b
    threshold_bv = BitVecVal(WRAP_THRESHOLD, width)
    min_bv = BitVecVal(_BOTH_VAR_MIN, width)

    opt = Optimize()
    opt.add(ULT(wrapped, threshold_bv))
    opt.add(UGT(a, min_bv))
    opt.add(UGT(b, min_bv))
    opt.minimize(wrapped)

    if opt.check() != sat:
        return None
    m = opt.model()
    return {
        "witness_input": m[a].as_long(),
        "witness_input2": m[b].as_long(),
        "wrapped_size": m.eval(wrapped).as_long(),
    }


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
            (1 << width) // const_factor
            if info["arith_kind"] == "INT_MULT"
            else ((1 << width) - const_factor) & ((1 << width) - 1)
        )
        return _check_guard_on_var(
            func, info["var_vn"], safe_max, width, alloc_block, dom, branches, cmp_list, sliced
        )

    # Both-variable: guard must constrain at least one operand tightly enough
    # that the product of two bounded values cannot wrap.
    # Check each variable independently: if either is bounded below sqrt(2^w),
    # the product is bounded below 2^w regardless of the other.
    sqrt_max = int((1 << width) ** 0.5)
    a_guarded = _check_guard_on_var(
        func, info["var_vn"], sqrt_max, width, alloc_block, dom, branches, cmp_list, sliced
    )
    b_guarded = _check_guard_on_var(
        func, var_vn2, sqrt_max, width, alloc_block, dom, branches, cmp_list, sliced
    )
    return a_guarded or b_guarded


def _check_guard_on_var(
    func, var_vn, safe_max, width, alloc_block, dom, branches, cmp_list, sliced
):
    """Check if any dominating guard bounds *var_vn* at or below *safe_max*."""
    var_slice = sliced(var_vn)

    for cbr_block, false_block, true_block, cond_vn in branches:
        if not dom.dominates(cbr_block, alloc_block):
            continue
        cond_slice = sliced(cond_vn)
        if not (var_slice & cond_slice):
            continue
        alloc_on_true = dom.dominates(true_block, alloc_block)
        alloc_on_false = dom.dominates(false_block, alloc_block)
        if not alloc_on_true and not alloc_on_false:
            continue
        sink_on_true = alloc_on_true

        for cmp_op in cmp_list:
            cmp_out = op_output_vn(cmp_op)
            if cmp_out not in cond_slice:
                continue
            cmp_inputs = cmp_op.get("inputs", [])
            if len(cmp_inputs) < 2:
                continue
            in0 = input_vn(cmp_inputs[0])
            in1 = input_vn(cmp_inputs[1])
            hit0 = bool(sliced([in0]) & var_slice) if in0 else False
            hit1 = bool(sliced([in1]) & var_slice) if in1 else False
            if hit0 == hit1:
                continue
            li = 0 if hit0 else 1

            len_idx_map = {(cmp_op["seq"], li): True}
            factor_bv = BitVec("factor", width)
            cond_expr = _build_condition(func, cond_vn, 0, width, factor_bv, len_idx_map, set())
            if cond_expr is None:
                continue
            branch_expr = cond_expr if sink_on_true else Not(cond_expr)

            opt = Optimize()
            opt.add(branch_expr)
            opt.add(UGT(factor_bv, BitVecVal(safe_max, width)))
            if opt.check() != sat:
                return True
    return False


def _build_candidate(func, info, proof):
    callee = info["callee"]
    arith_kind = info["arith_kind"]
    const_factor = info["const_factor"]
    witness = proof["witness_input"]
    wrapped = proof["wrapped_size"]
    w = info["width"]
    addr = info["addr"]

    if const_factor is None:
        witness2 = proof.get("witness_input2", 0)
        desc = f"{witness} * {witness2} = {wrapped} (mod 2^{w})"
    elif arith_kind == "INT_MULT":
        desc = f"{witness} * {const_factor} = {wrapped} (mod 2^{w})"
    else:
        desc = f"{witness} + {const_factor} = {wrapped} (mod 2^{w})"

    return {
        "function": func.name,
        "file": func.path,
        "func_addr_hex": hex(addr_int(func.entry)),
        "sink": callee,
        "sink_addr": addr_int(addr),
        "guard_type": "int_overflow",
        "z3_status": "sat",
        "z3_witness": witness,
        "alloc_size": wrapped,
        "alloc_hex": hex(wrapped),
        "guard_const": None,
        "guard_hex": None,
        "gap": None,
        "alloc_call": f"{callee}({arith_kind.lower()} wraps)",
        "alloc_line": addr_int(addr),
        "guard_line": None,
        "guard_check": f"{arith_kind} wraps: {desc}",
        "cmp_op": None,
        "signed": False,
        "inclusive": False,
        "width_bits": w,
        "capacity_source": "arithmetic_wrap",
        "capacity_confidence": "high" if const_factor is not None else "medium",
        "arith_kind": arith_kind,
        "const_factor": const_factor,
        "wrapped_size": wrapped,
        "path_verified": True,
    }


def check_int_overflow(func) -> list[dict]:
    """Detect integer overflow in allocation sizes.

    Returns a list of candidate dicts, or an empty list.
    """
    alloc_infos = _find_alloc_with_arith(func)
    if not alloc_infos:
        return []

    dom = Dominators(func)
    cmp_list = compare_ops(func)
    branches = build_branches(func)
    sliced = make_slice_cache(func)

    candidates = []
    for info in alloc_infos:
        proof = _prove_wrap(info["arith_kind"], info["const_factor"], info["width"])
        if proof is None:
            continue
        if branches and cmp_list:
            if _guard_prevents_wrap(func, info, dom, branches, cmp_list, sliced):
                continue
        candidates.append(_build_candidate(func, info, proof))
    return candidates
