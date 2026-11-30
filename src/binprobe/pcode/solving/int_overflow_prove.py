"""Z3 wrap proofs and candidate building for integer overflow detection.

Split from ``int_overflow.py`` to stay under the 400-line limit.
"""

from z3 import UGT, ULT, BitVec, BitVecVal, Optimize, sat

from .helpers import addr_int

WRAP_THRESHOLD = 256
_BOTH_VAR_MIN = 256
_VALID_ARITH = ("INT_MULT", "INT_ADD")


def _prove_wrap(arith_kind, const_factor, width):
    """Z3: prove wrapping is possible, return witness or None."""
    assert arith_kind in _VALID_ARITH, arith_kind
    if const_factor is None:
        return _prove_wrap_both_var(width, arith_kind)
    if arith_kind == "INT_MULT" and const_factor <= 1:
        return None
    if arith_kind == "INT_ADD" and const_factor == 0:
        return None

    factor = BitVec("factor", width)
    const_bv = BitVecVal(const_factor, width)
    threshold_bv = BitVecVal(WRAP_THRESHOLD, width)

    if arith_kind == "INT_MULT":
        wrapped = factor * const_bv
        safe_max = ((1 << width) - 1) // const_factor
        overflow_cond = UGT(factor, BitVecVal(safe_max, width))
    else:
        wrapped = factor + const_bv
        wrap_floor = (1 << width) - const_factor - 1
        overflow_cond = UGT(factor, BitVecVal(wrap_floor & ((1 << width) - 1), width))

    opt = Optimize()
    opt.add(ULT(wrapped, threshold_bv))
    opt.add(overflow_cond)
    opt.minimize(wrapped)

    if opt.check() != sat:
        return None
    m = opt.model()
    witness_input = m[factor].as_long()
    wrapped_size = m.eval(wrapped).as_long()

    return {
        "witness_input": witness_input,
        "wrapped_size": wrapped_size,
        "min_trigger_value": _min_trigger(arith_kind, const_factor, width),
    }


def _min_trigger(arith_kind, const_factor, width):
    """Minimum input value that causes arithmetic wrap."""
    assert arith_kind in _VALID_ARITH, arith_kind
    full = 1 << width
    if arith_kind == "INT_MULT":
        safe_max = (full - 1) // const_factor
        return safe_max + 1
    # INT_ADD
    return full - const_factor


def _prove_wrap_both_var(width, arith_kind="INT_MULT"):
    """Z3: prove two variable operands can wrap via multiply or add."""
    a = BitVec("a", width)
    b = BitVec("b", width)
    wrapped = a + b if arith_kind == "INT_ADD" else a * b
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


def build_candidate(func, info, proof):
    """Build a candidate dict from allocator info and Z3 proof."""
    callee = info["callee"]
    arith_kind = info["arith_kind"]
    const_factor = info["const_factor"]
    witness = proof["witness_input"]
    wrapped = proof["wrapped_size"]
    w = info["width"]
    addr = info["addr"]

    if const_factor is None:
        witness2 = proof["witness_input2"]
        op_sym = "+" if arith_kind == "INT_ADD" else "*"
        desc = f"{witness} {op_sym} {witness2} = {wrapped} (mod 2^{w})"
    elif arith_kind == "INT_MULT":
        desc = f"{witness} * {const_factor} = {wrapped} (mod 2^{w})"
    else:
        desc = f"{witness} + {const_factor} = {wrapped} (mod 2^{w})"

    cand = {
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
    if "min_trigger_value" in proof:
        cand["min_trigger_value"] = proof["min_trigger_value"]
    return cand
