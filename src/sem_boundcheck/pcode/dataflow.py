"""Backward def-use slicing over the SSA pcode.

The old pipeline had no data-flow at all; this is the core it lacked. Starting
from a varnode, we walk the def-use graph backward (output vn -> defining op ->
its input vns) and collect every varnode and every inlined constant reachable.

Reachability deliberately crosses CAST / COPY / PTRADD / PTRSUB / MULTIEQUAL /
INT_ZEXT / INT_SEXT / SUBPIECE / INT_ADD / INT_SUB and the rest uniformly: we
follow *all* input varnodes of each defining op, so pointer arithmetic and SSA
phi nodes are transparent without special-casing.
"""

from .model import input_const, input_vn


def backward_slice(func, start_vns, max_ops=4000, opaque=None):
    """Backward def-use slice from one or more start varnodes.

    Returns ``(vns, consts)``: the set of varnode ids reached (including the
    starts) and the set of inlined constant values seen on ops in the slice.

    ``opaque`` is a set of opcodes whose inputs are NOT followed (the node is
    kept, but we stop descending). Passing ``{"LOAD", "STORE"}`` keeps the slice
    out of pointer address arithmetic, where struct-field offsets masquerade as
    guard constants.
    """
    if isinstance(start_vns, str):
        start_vns = [start_vns]
    opaque = opaque or set()

    vns = set()
    consts = set()
    stack = [v for v in start_vns if v is not None]
    steps = 0

    while stack and steps < max_ops:
        vn = stack.pop()
        if vn in vns:
            continue
        vns.add(vn)
        steps += 1

        op = func.def_op(vn)
        if op is None:
            continue
        if op.get("op") in opaque:
            continue
        for inp in op.get("inputs", []):
            c = input_const(inp)
            if c is not None:
                consts.add(c)
                continue
            iv = input_vn(inp)
            if iv is not None and iv not in vns:
                stack.append(iv)

    return vns, consts


def shared_varnodes(slice_a, slice_b):
    """Varnodes common to two slices — the link test between guard and length."""
    return slice_a & slice_b
