"""Backward def-use slicing over the SSA pcode.

The old pipeline had no data-flow at all; this is the core it lacked. Starting
from a varnode, we walk the def-use graph backward (output vn -> defining op ->
its input vns) and collect every varnode and every inlined constant reachable.

Reachability deliberately crosses CAST / COPY / PTRADD / PTRSUB / MULTIEQUAL /
INT_ZEXT / INT_SEXT / SUBPIECE / INT_ADD / INT_SUB and the rest uniformly: we
follow *all* input varnodes of each defining op, so pointer arithmetic and SSA
phi nodes are transparent without special-casing.
"""

from ..ir.model import input_const, input_vn

TRANSPARENT_OPS = frozenset(
    {
        "CAST",
        "COPY",
        "INT_ZEXT",
        "INT_SEXT",
        "SUBPIECE",
    }
)

OFFSET_OPS = frozenset({"INT_ADD", "PTRADD", "PTRSUB", "INT_SUB"})


_MAX_INTERPROC_DEPTH = 2
_MAX_CALLEE_OPS = 50


class SliceTooLarge(Exception):
    """A backward slice hit its size cap — the result would be incomplete.

    Raised instead of silently returning a truncated slice: a partial slice can
    drop the very varnode that links a guard to a length, turning a real finding
    into a silent miss. The caller surfaces it as an analysis failure.
    """


def backward_slice(func, start_vns, max_ops=4000, opaque=None, resolve_callee=None, _depth=0):
    """Backward def-use slice from one or more start varnodes.

    Returns ``(vns, consts)``: the set of varnode ids reached (including the
    starts) and the set of inlined constant values seen on ops in the slice.

    ``opaque`` is a set of opcodes whose inputs are NOT followed (the node is
    kept, but we stop descending). Passing ``{"LOAD", "STORE"}`` keeps the slice
    out of pointer address arithmetic, where struct-field offsets masquerade as
    guard constants.

    ``resolve_callee`` is an optional callback ``(name, addr) → Func | None``.
    When provided and a CALL op's output is in the slice, the callee is loaded
    and its return value traced. If the callee is a small pure function returning
    a constant, that constant is added to ``consts``.
    """
    if isinstance(start_vns, str):
        start_vns = [start_vns]
    opaque = opaque or set()

    vns = set()
    consts = set()
    stack = [v for v in start_vns if v is not None]
    steps = 0

    while stack:
        if steps >= max_ops:
            raise SliceTooLarge(f"backward slice exceeded {max_ops} varnodes")
        vn = stack.pop()
        if vn in vns:
            continue
        vns.add(vn)
        steps += 1

        op = func.def_op(vn)
        if op is None:
            continue
        opc = op.get("op", "")
        if opc in opaque:
            continue
        if opc == "CALL" and resolve_callee and _depth < _MAX_INTERPROC_DEPTH:
            rc = _try_resolve_call_const(func, op, resolve_callee, _depth)
            if rc is not None:
                consts.add(rc)
        for inp in op.get("inputs", []):
            c = input_const(inp)
            if c is not None:
                consts.add(c)
                continue
            iv = input_vn(inp)
            if iv is not None and iv not in vns:
                stack.append(iv)

    return vns, consts


def _try_resolve_call_const(func, call_op, resolve_callee, depth):
    """Follow into a callee to recover a constant return value, or None."""
    callee_name = None
    callee_addr = None
    seq = call_op.get("seq")
    for call in func.calls:
        if call.get("seq") == seq:
            callee_name = call.get("callee")
            callee_addr = call.get("callee_addr")
            break
    if callee_addr is None:
        inputs = call_op.get("inputs", [])
        if inputs:
            callee_addr = inputs[0].get("addr") or inputs[0].get("const")
    if not callee_name or callee_addr is None:
        return None
    addr_hex = f"{callee_addr:08x}" if isinstance(callee_addr, int) else str(callee_addr)
    callee_func = resolve_callee(callee_name, addr_hex)
    if callee_func is None or len(callee_func.ops) > _MAX_CALLEE_OPS:
        return None
    return _resolve_return_const(callee_func, resolve_callee, depth + 1)


def _resolve_return_const(callee_func, resolve_callee, depth):
    """Return the constant a callee always returns, or None."""
    rets = [o for o in callee_func.ops if o.get("op") == "RETURN"]
    if not rets:
        return None
    ret_consts = set()
    for ret in rets:
        ins = ret.get("inputs", [])
        if len(ins) < 2:
            return None
        c = input_const(ins[1])
        if c is not None:
            ret_consts.add(c)
            continue
        rv = input_vn(ins[1])
        if rv is None:
            return None
        try:
            sub_vns, sub_consts = backward_slice(
                callee_func,
                rv,
                max_ops=200,
                resolve_callee=resolve_callee,
                _depth=depth,
            )
        except SliceTooLarge:
            return None
        for svn in sub_vns:
            dop = callee_func.def_op(svn)
            if dop and dop.get("op") in ("CALL", "CALLIND", "LOAD", "STORE"):
                return None
        if len(sub_consts) != 1:
            return None
        ret_consts.update(sub_consts)
    if len(ret_consts) == 1:
        return ret_consts.pop()
    return None


def classify_phi_inputs(func, phi_op, header_id, dom):
    """Split MULTIEQUAL inputs into (initial_vn, iterated_vn) by dominance.

    The input whose def-block is dominated by the loop header is the
    iterated value; the other is the initial (pre-loop) value.
    """
    initial_vn = None
    iterated_vn = None
    for phi_inp in phi_op.get("inputs", []):
        iv = input_vn(phi_inp)
        if iv is None:
            continue
        def_seq = func.defmap.get(iv)
        if def_seq is None:
            initial_vn = iv
            continue
        def_block = func.block_of_seq.get(def_seq)
        if def_block is None:
            initial_vn = iv
            continue
        if dom.dominates(header_id, def_block):
            iterated_vn = iv
        else:
            initial_vn = iv
    return initial_vn, iterated_vn


def walk_def_chain(func, vn, through, target=None):
    """Walk backward through the def chain via ``through`` ops.

    Follows the first varnode input of each op in ``through``.  Returns
    ``(op, vn)`` when ``target`` is hit (if given) or when a non-through
    op is reached (if no target).  Returns None on cycle, missing def,
    or opaque op when a target is specified.
    """
    visited: set[str] = set()
    while vn and vn not in visited:
        visited.add(vn)
        op = func.def_op(vn)
        if op is None:
            break
        if target and op["op"] == target:
            return op, vn
        if op["op"] in through:
            inp = op.get("inputs", [None])[0]
            vn = inp.get("vn") if inp and isinstance(inp, dict) else None
            continue
        if not target:
            return op, vn
        break
    return None


def resolve_const(func, vn, depth=8):
    """Constant *value* of ``vn`` reached through transparent ops, else None.

    Only a constant that actually equals ``vn`` is returned:

    - a const input of a transparent op (COPY/CAST/ZEXT/SEXT/SUBPIECE), whose
      output equals its data input, or
    - an op whose single input is that constant and which has no other inputs.

    A const *operand* of an arithmetic op is NOT the value of the output
    (``INT_ADD(y, 5)`` is ``y+5``, not ``5``), so such ops return None instead
    of leaking the operand. Earlier this returned the first const input of ANY
    op, mis-recovering caller-site argument constants.
    """
    for _ in range(depth):
        if vn is None:
            return None
        op = func.def_op(vn)
        if op is None:
            return None
        inputs = op.get("inputs", [])
        if op["op"] in TRANSPARENT_OPS:
            # Output equals the (single) data input: a const there is the value.
            c = input_const(inputs[0]) if inputs else None
            if c is not None:
                return c
            vn = input_vn(inputs[0]) if inputs else None
            continue
        # Non-transparent op: trust a const only when it is the lone input and
        # no varnode operand participates (e.g. a materialize-constant op).
        var_inputs = [input_vn(i) for i in inputs if input_vn(i) is not None]
        consts = [c for c in (input_const(i) for i in inputs) if c is not None]
        if not var_inputs and len(consts) == 1:
            return consts[0]
        return None
    return None


def shared_varnodes(slice_a, slice_b):
    """Varnodes common to two slices — the link test between guard and length."""
    return slice_a & slice_b
