"""Upper-bound computation on allocator size-expression operands.

Recursive descent through the full arithmetic def-chain. At each node, computes
the bound from the operation and its children's bounds. Used by the int-overflow
checker to suppress findings where bounded inputs (e.g. ``strlen`` of a
known-capacity buffer) make wrapping physically impossible.
"""

from __future__ import annotations

import logging

from ..analysis.dataflow import TRANSPARENT_OPS
from ..analysis.pointers import resolve_pointer
from ..analysis.stack_capacity import stack_local_capacity
from ..analysis.struct_fields import struct_field_capacity
from ..ir.model import input_const, input_vn

log = logging.getLogger(__name__)

_STRLEN_FUNCS = frozenset({"strlen", "strnlen", "wcslen", "__strlen_chk"})
_MAX_DEPTH = 8


def _strlen_buf_capacity(func, call_seq, caller_ctx):
    """Capacity of the buffer argument to a strlen-family call, or None.

    Tries local capacity first (stack local, struct field gap). Falls back to
    interprocedural recovery via ``caller_param_capacity`` when the buffer is a
    function parameter — the capacity lives in the caller, not this function.
    """
    call = next((c for c in func.calls if c["seq"] == call_seq), None)
    if call is None:
        return None
    args = call.get("args", [])
    if not args:
        return None
    buf_vn = input_vn(args[0])
    if buf_vn is None:
        return None

    # Local: direct stack local (the varnode IS the buffer).
    stor = func.storage(buf_vn)
    if stor and stor.get("kind") == "stack":
        so = stor.get("stack_offset")
        if so is not None:
            for loc in func.locals:
                ls = loc.get("storage", {})
                if ls.get("kind") == "stack" and ls.get("stack_offset") == so:
                    sz = loc.get("size")
                    if sz and sz > 0:
                        return sz

    # Pointer into stack local or struct field gap.
    cap, _ = stack_local_capacity(func, buf_vn)
    if cap is not None:
        return cap
    cap, _ = struct_field_capacity(func, buf_vn)
    if cap is not None:
        return cap

    # Interprocedural: buffer is a parameter pointer — capacity from callers.
    if caller_ctx is not None:
        base_key, _off = resolve_pointer(func, buf_vn)
        if base_key and base_key.split("/")[0].startswith("param_"):
            from ..analysis.callers import caller_param_capacity

            result = caller_param_capacity(func, buf_vn, caller_ctx)
            if result is not None:
                return result[0]  # (cap, source, confidence, detail)

    return None


def operand_upper_bound(func, vn_id, width, _visited=None, caller_ctx=None):
    """Upper bound on a variable in an allocator size expression, or None.

    Walks the full arithmetic def-chain via recursive descent:

    - ``CALL`` to strlen-family → buffer capacity (leaf).
    - ``INT_ADD(a, b)`` → ``bound_a + bound_b``.
    - ``INT_MULT(a, b)`` → ``bound_a * bound_b``.
    - ``INT_LEFT(a, shift)`` → ``bound_a << shift``.
    - ``INT_ZEXT(a)`` → ``2^(source_bits) - 1``.
    - ``INT_AND(a, mask)`` → ``mask``.
    - ``CAST`` / ``COPY`` / transparent → pass through.
    - Constant → constant value.
    - Anything else (LOAD, parameter, phi, unknown CALL) → ``None``.

    Returns ``None`` when ANY leaf is unbounded — the expression stays
    unconstrained in the proof (conservative: finding fires).

    When a combined bound exceeds ``2^width``, returns ``None`` — the wrap is
    still possible even with bounded inputs.
    """
    if _visited is None:
        _visited = set()
    if vn_id is None or vn_id in _visited or len(_visited) >= _MAX_DEPTH:
        return None
    _visited.add(vn_id)
    full = 1 << width

    dop = func.def_op(vn_id)
    if dop is None:
        return None
    oc = dop.get("op")
    ins = dop.get("inputs", [])

    # --- Leaf: CALL to strlen-family → bound = buffer capacity ---
    if oc == "CALL":
        seq = dop["seq"]
        callee = ""
        for c in func.calls:
            if c["seq"] == seq:
                callee = c.get("callee", "")
                break
        if callee in _STRLEN_FUNCS:
            return _strlen_buf_capacity(func, seq, caller_ctx)
        return None

    # --- Arithmetic: recurse into children, combine per operation ---
    if oc == "INT_ADD" and len(ins) >= 2:
        return _combine(func, ins, width, _visited, full, sum, caller_ctx)

    if oc == "INT_MULT" and len(ins) >= 2:
        return _combine(func, ins, width, _visited, full, _product, caller_ctx)

    if oc == "INT_LEFT" and len(ins) >= 2:
        shift = input_const(ins[1])
        if shift is None:
            return None
        base = input_const(ins[0])
        if base is None:
            base = operand_upper_bound(func, input_vn(ins[0]), width, _visited, caller_ctx)
        if base is None:
            return None
        result = base << shift
        return result if result < full else None

    # INT_ZEXT: the source value may overflow at its NARROWER width before the
    # extension.  E.g. a 32-bit multiply that wraps, then gets zext'd to 64-bit
    # — the 64-bit result looks small but the 32-bit arithmetic already wrapped.
    # Return None (no bound) so the finding is not falsely suppressed.
    if oc == "INT_ZEXT":
        return None

    if oc == "INT_AND" and len(ins) >= 2:
        for i in ins:
            cc = input_const(i)
            if cc is not None and 0 <= cc < full:
                return cc
        return None

    # --- MULTIEQUAL (phi): bound = max of all inputs' bounds ---
    # Each phi input is an independent path — give each a FRESH visited set
    # (seeded with the current node to prevent infinite phi↔phi cycles) so
    # nodes reachable from one input don't block another input's walk.
    if oc == "MULTIEQUAL" and ins:
        best = 0
        for i in ins:
            cc = input_const(i)
            if cc is not None:
                best = max(best, cc)
            else:
                branch_visited = _visited | {vn_id}
                b = operand_upper_bound(func, input_vn(i), width, branch_visited, caller_ctx)
                if b is None:
                    return None
                best = max(best, b)
        return best if best < full else None

    # --- Transparent ops: pass through ---
    if oc in TRANSPARENT_OPS and ins:
        cc = input_const(ins[0])
        if cc is not None:
            return cc
        return operand_upper_bound(func, input_vn(ins[0]), width, _visited, caller_ctx)

    return None


def _combine(func, ins, width, visited, full, combine_fn, caller_ctx):
    """Collect bounds for all inputs, combine with *combine_fn*."""
    bounds = []
    for i in ins:
        cc = input_const(i)
        if cc is not None:
            bounds.append(cc)
        else:
            b = operand_upper_bound(func, input_vn(i), width, visited, caller_ctx)
            if b is None:
                return None
            bounds.append(b)
    result = combine_fn(bounds)
    return result if result < full else None


def _product(values):
    r = 1
    for v in values:
        r *= v
    return r
