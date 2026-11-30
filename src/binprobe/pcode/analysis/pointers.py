"""Resolve a pointer varnode to a ``(base_key, offset)`` pair.

Used to link an allocation to the buffer a sink writes, *structurally* rather than
by execution order: the allocated pointer is stored into some struct field, and
the sink's destination is later loaded back from that same field. The allocation
is often textually after the sink (it fills the buffer for the *next* call), so
plain def-use cannot connect them — field identity can.

``base_key`` is a stable string for the base object: a varnode with no in-function
definition resolves to ``"<highvar>/<storage-description>"`` (e.g. a parameter or
global), while a value produced by a ``CALL`` resolves to an opaque
``"CALL@<addr>"`` marker. A ``LOAD`` is followed through one level by default:
the address being loaded from is resolved, and the result is encoded as
``"<pre_base>[<pre_offset_hex>]"`` (e.g. ``"param_1/a0:4[0x10]"`` for a field
at offset 0x10 of param_1 accessed through a pointer dereference).  A second
``LOAD`` in the chain falls back to the opaque ``"LOAD@<addr>"`` form.
``offset`` sums the constant displacements folded along the way.
"""

from ..ir.model import input_const, input_vn
from .dataflow import SliceTooLarge

# INDIRECT models the same varnode re-materialized across a call (its
# second input is the affecting op seq, not data), so it is transparent
# for base-pointer resolution.
_TRANSPARENT = {
    "CAST",
    "COPY",
    "INT_ZEXT",
    "INT_SEXT",
    "SUBPIECE",
    "INDIRECT",
}
_ADD = {"INT_ADD", "PTRADD"}
_SUB = {"INT_SUB", "PTRSUB"}


def _displacement(opcode, consts, const_idx):
    """Byte displacement of an add/sub operand, scaling PTRADD by its step.

    ``PTRADD(base, 106, 8)`` addresses ``base + 848`` bytes: the third const
    input is the element size. Folding the raw index (106) would never match
    the exporter's byte field offsets in ``alloc_map.json``.
    """
    disp = consts[const_idx] if opcode in _ADD else -consts[const_idx]
    if opcode == "PTRADD" and len(consts) > 2 and consts[2] is not None:
        disp *= consts[2]
    return disp


def resolve_pointer(func, vn, _depth=0, _loads_left=1, _visited=None):
    """Resolve ``vn`` to ``(base_key, offset)``. Pure structural, no execution order."""
    if vn is None or _depth > 64:
        return (None, 0)
    if _visited is not None and vn in _visited:
        return (None, 0)
    op = func.def_op(vn)
    if op is None:
        v = func.varnodes.get(vn, {})
        storage = v.get("storage") or {}
        return (f"{v.get('highvar')}/{storage.get('description')}", 0)

    opcode = op.get("op")
    inputs = op.get("inputs", [])

    if opcode == "MULTIEQUAL" and inputs:
        visited = _visited if _visited is not None else set()
        visited = visited | {vn}
        base_key = None
        offset = None
        for inp in inputs:
            arm_vn = input_vn(inp)
            if arm_vn is None:
                continue
            b, o = resolve_pointer(func, arm_vn, _depth + 1, _loads_left, visited)
            if b is None:
                # An arm that cannot be resolved → unknown
                return (None, 0)
            if base_key is None:
                base_key, offset = b, o
            elif b != base_key:
                # Arms disagree on base → unknown
                return (None, 0)
            elif o != offset:
                # Same base but different offsets: keep base, offset unknown
                offset = None
        if base_key is None:
            return (None, 0)
        return (base_key, offset if offset is not None else 0)

    if opcode in _TRANSPARENT and inputs:
        first = input_vn(inputs[0])
        if first is not None:
            return resolve_pointer(func, first, _depth + 1, _loads_left, _visited)

    if opcode in _ADD or opcode in _SUB:
        # NOTE: constant displacements are folded as-is (unsigned). A negative
        # stack offset such as 0xffffffcc therefore folds to a large positive
        # number rather than -0x34. Field *identity* still matches (the same slot
        # always yields the same key), so struct-field linking is unaffected; it
        # only makes a stack-slot offset unreadable as a signed number. Out-param
        # linking keys on INDIRECT call addresses, not on this value, so it does
        # not rely on the sign here.
        vns = [input_vn(i) for i in inputs]
        consts = [input_const(i) for i in inputs]
        # one varnode base + one constant displacement
        if len(inputs) >= 2 and vns[0] is not None and consts[1] is not None:
            base, off = resolve_pointer(func, vns[0], _depth + 1, _loads_left, _visited)
            disp = _displacement(opcode, consts, 1)
            return (base, off + disp)
        if len(inputs) >= 2 and vns[1] is not None and consts[0] is not None:
            base, off = resolve_pointer(func, vns[1], _depth + 1, _loads_left, _visited)
            disp = _displacement(opcode, consts, 0)
            return (base, off + disp)
        # base + variable index: follow the base operand, offset is non-constant
        if vns[0] is not None:
            return resolve_pointer(func, vns[0], _depth + 1, _loads_left, _visited)

    if opcode == "LOAD":
        if _loads_left > 0 and len(inputs) >= 2:
            addr_vn = input_vn(inputs[1])
            if addr_vn is not None:
                pre_base, pre_off = resolve_pointer(
                    func, addr_vn, _depth + 1, _loads_left - 1, _visited
                )
                if pre_base is not None and not pre_base.startswith("None/"):
                    return (f"{pre_base}[{pre_off:#x}]", 0)
        return (f"LOAD@{op.get('addr')}", 0)
    if opcode in ("CALL", "CALLIND"):
        return (f"CALL@{op.get('addr')}", 0)

    return (f"{opcode}@{op.get('addr')}", 0)


def dest_fields(func, dest_vn, max_ops=2000):
    """Candidate struct fields a sink's destination buffer may come from.

    Returns the set of ``(base_key, offset)`` fields read by *any* ``LOAD`` in the
    destination pointer's backward slice — the buffer base is fetched from one of
    them (possibly through several levels of pointer indirection, so we do not try
    to guess which single load is "the" base). Also includes the destination's own
    direct base (for a stack/param buffer addressed without a load). An allocation
    whose stored field appears in this set is the buffer the sink writes.
    """
    fields = set()
    if dest_vn is None:
        return fields

    direct = resolve_pointer(func, dest_vn)
    if direct[0] is not None and not direct[0].startswith(("LOAD@", "CALL@")):
        fields.add(direct)

    seen = set()
    stack = [dest_vn]
    steps = 0
    while stack:
        if steps >= max_ops:
            raise SliceTooLarge(f"dest-field walk exceeded {max_ops} varnodes")
        vn = stack.pop()
        if vn is None or vn in seen:
            continue
        seen.add(vn)
        steps += 1
        op = func.def_op(vn)
        if op is None:
            continue
        inputs = op.get("inputs", [])
        if op.get("op") == "LOAD" and len(inputs) >= 2:
            field = resolve_pointer(func, input_vn(inputs[1]))
            if field[0] is not None:
                fields.add(field)
        for inp in inputs:
            iv = input_vn(inp)
            if iv is not None and iv not in seen:
                stack.append(iv)
    return fields
