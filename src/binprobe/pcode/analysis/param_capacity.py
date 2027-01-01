"""Parameter-as-capacity recovery.

When a copy destination is a bare function parameter (``param_N``) and the
function bounds the copy length by *another* parameter (``param_M``) through an
ordering guard, ``param_M`` is the buffer's declared capacity. If every caller
passes a constant for ``param_M``, that constant is the capacity.

This is the ``f(fd, buf, cap)`` idiom (e.g. a record reader that checks
``len < cap`` before each write): the size travels next to the buffer and the
function's own guard proves which parameter is the bound. Grounded in the guard
usage plus call-site constants, it is not a positional guess — the sibling
argument is only trusted because an ordering compare in the function links it to
the copy length.
"""

from __future__ import annotations

from ..ir.model import input_vn
from .callers import caller_arg_constants, dest_param_index
from .dataflow import SliceTooLarge, backward_slice
from .pointers import resolve_pointer

# Ordering compares only — a bound check, not an equality/dispatch test. Defined
# locally to avoid an analysis→solving import cycle.
_ORDER_CMP = frozenset({"INT_LESS", "INT_LESSEQUAL", "INT_SLESS", "INT_SLESSEQUAL"})


def param_bound_capacity(func, sink, caller_ctx):
    """Capacity of a parameter buffer from a caller-fixed length-bound parameter.

    Returns ``(size, detail)`` or ``(None, None)``.
    """
    if caller_ctx is None or sink.dest_vn is None or sink.length_vn is None:
        return None, None

    base_key, _ = resolve_pointer(func, sink.dest_vn)
    if not base_key:
        return None, None
    dest_param = base_key.split("/")[0]
    if not dest_param.startswith("param_"):
        return None, None

    try:
        len_slice, _ = backward_slice(func, sink.length_vn)
    except SliceTooLarge:
        return None, None

    best: tuple[int, str] | None = None
    for op in func.ops:
        if op.get("op") not in _ORDER_CMP:
            continue
        ins = op.get("inputs", [])
        if len(ins) < 2:
            continue
        for bi, li in ((0, 1), (1, 0)):
            bvn = input_vn(ins[bi])
            lvn = input_vn(ins[li])
            if bvn is None or lvn is None:
                continue
            idx = dest_param_index(func, bvn)
            if idx is None:
                continue
            bparam = f"param_{idx + 1}"
            if bparam == dest_param:
                continue  # the bound must be a *different* parameter
            try:
                l_slice, _ = backward_slice(func, lvn)
            except SliceTooLarge:
                continue
            if not (l_slice & len_slice):
                continue  # this compare does not constrain the copy length
            consts = caller_arg_constants(func, bvn, caller_ctx)
            if not consts:
                continue
            c = min(consts)  # smallest declared capacity across call sites
            if c <= 0:
                continue
            if best is None or c < best[0]:
                best = (c, bparam)

    if best is None:
        return None, None
    return best[0], f"{best[1]}={best[0]} [caller-fixed length bound]"
