"""Cross-function allocation map from ghidra-decomp ``--alloc-map`` output.

Loads ``alloc_map.json`` and indexes it by struct-field offset for fast lookup
during capacity recovery. When a sink's destination traces to a struct field
but no in-function allocation stores to that field, the global map provides
the allocation size from whichever function DID allocate it.
"""

import json
import logging
from pathlib import Path
from typing import NamedTuple

from ..ir.model import Func, input_const, input_vn
from .dataflow import SliceTooLarge, backward_slice

log = logging.getLogger(__name__)


class FieldCap(NamedTuple):
    """One allocation indexed by a struct-field offset.

    ``size`` is ``None`` when the allocation size is a runtime variable
    (config-backed, e.g. ``daemon->packet = safe_malloc(edns_pktsz + 1035)``);
    ``size_vn`` then names the varnode holding the size expression in the
    allocating function's pcode, and ``function_addr`` locates that pcode file.
    ``base_type`` carries the storing field's base type so colliding offsets
    across distinct structs can be disambiguated.
    """

    size: int | None
    detail: str
    size_vn: str | None
    function: str
    function_addr: str
    base_type: str | None


def load_field_caps(decomp_dir):
    """Build ``{field_offset: [FieldCap, ...]}`` from alloc_map.json.

    Variable-size entries are kept with ``size=None`` (marked ``config-backed``
    in ``detail``) instead of being dropped — they still prove *which*
    allocation backs the field, and a later stage can resolve a concrete size
    from the allocating function's pcode via ``size_vn``. Returns None when the
    file does not exist (ghidra-decomp was run without ``--alloc-map``).
    """
    path = Path(decomp_dir) / "alloc_map.json"
    if not path.exists():
        return None
    try:
        with open(path) as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        log.warning("corrupt or unreadable alloc_map.json, skipping")
        return None
    by_offset: dict[int, list[FieldCap]] = {}
    for entry in data.get("entries", []):
        size = entry.get("size")
        for store in entry.get("stores", []):
            off = store.get("field_offset")
            if off is None:
                continue
            callee = entry.get("callee", "?")
            function = entry.get("function", "?")
            if size is None:
                detail = f"{callee}(var) @{function} [config-backed]"
            else:
                detail = f"{callee}({size}) @{function}"
            by_offset.setdefault(off, []).append(
                FieldCap(
                    size=size,
                    detail=detail,
                    size_vn=entry.get("size_vn"),
                    function=function,
                    function_addr=entry.get("function_addr", ""),
                    base_type=store.get("base_type"),
                )
            )
    n_entries = len(data.get("entries", []))
    n_var = sum(1 for caps in by_offset.values() for c in caps if c.size is None)
    log.debug(
        "alloc map: %d field offsets from %d entries (%d variable-size)",
        len(by_offset),
        n_entries,
        n_var,
    )
    return by_offset


def pick_field_cap(matches):
    """The one trusted capacity record among several at the same offset.

    Several entries may store allocations into the same struct-field offset.
    When they carry concrete sizes they are trusted conservatively (smallest) —
    UNLESS they come from distinct base types AND disagree on size: then the
    offset is shared by different structs and no entry may be trusted for this
    destination. Variable-size records never back a concrete pick.
    """
    concrete = [m for m in matches if m.size is not None]
    if not concrete:
        return None
    base_types = {m.base_type for m in concrete if m.base_type is not None}
    if len(base_types) > 1 and len({m.size for m in concrete}) > 1:
        return None
    return min(concrete, key=lambda m: m.size)


_SIZE_FLOOR_MAX = 0x1000000  # same plausibility ceiling as guard constants
_PASSTHROUGH = {"COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE", "INDIRECT"}
_FUNC_CACHE_CAP = 512
_func_cache: dict = {}


def _allocating_func(decomp_dir, function_addr):
    """The allocating function's pcode model, cached by file path."""
    funcs_dir = Path(decomp_dir) / "functions"
    if not funcs_dir.exists() or not function_addr:
        return None
    for pf in funcs_dir.glob(f"{function_addr}_*.pcode.json"):
        cached = _func_cache.get(str(pf))
        if cached is None:
            try:
                cached = Func.load(pf)
            except (ValueError, KeyError, OSError):
                log.debug("failed to load pcode %s", pf, exc_info=True)
                cached = False
            if len(_func_cache) >= _FUNC_CACHE_CAP:
                _func_cache.pop(next(iter(_func_cache)))
            _func_cache[str(pf)] = cached
        return cached or None
    return None


def _const_fold(func, vn, in_slice, memo):
    """Fold a size expression to a concrete int; None when not derivable.

    Unknown leaves (param/global loads, call results) fold to None. INT_ADD
    requires EVERY varnode arm to fold: ``malloc(len + 16)`` must not fold to
    16, because a dropped unknown arm turns a lower bound into a bogus capacity
    (a copy of ``len`` bytes then flags as overflow). A phi (MULTIEQUAL) takes
    the LARGEST known arm — a program-provided fallback is conventionally a
    floor for the config-driven arms (dnsmasq: ``phi(edns_pktsz, 512) + 1035``
    -> ``512 + 1035``), so an ADD whose arm is such a phi still folds (the phi
    itself is known). SUB/MULT require every operand known, since a partial
    fold there is not a floor.
    """
    if vn is None or vn not in in_slice:
        return None
    if vn in memo:
        return memo[vn]
    memo[vn] = None  # cycle guard
    op = func.def_op(vn)
    if op is None:
        return None
    opcode = op.get("op")
    inputs = op.get("inputs", [])
    arg_vns = [v for v in (input_vn(i) for i in inputs) if v is not None]

    # inline constant operands participate directly (``INT_ADD(v, 1035)``)
    const_inputs = [input_const(i) for i in inputs if input_vn(i) is None]
    const_sum = sum(c for c in const_inputs if c is not None)

    result = None
    if opcode in _PASSTHROUGH and arg_vns:
        result = _const_fold(func, arg_vns[0], in_slice, memo)
    elif opcode in _PASSTHROUGH and len(const_inputs) == 1 and const_inputs[0] is not None:
        result = const_inputs[0]  # COPY/CAST of an inline constant
    elif opcode == "INT_ADD":
        folded = [_const_fold(func, v, in_slice, memo) for v in arg_vns]
        if any(f is None for f in folded):
            # An unknown varnode arm (e.g. ``len`` in ``len + 16``) means the
            # sum is only a floor, never a trustworthy capacity.
            result = None
        else:
            result = sum(folded) + const_sum
    elif opcode in ("INT_SUB", "INT_MULT", "INT_DIV", "INT_SDIV"):
        vals = [_const_fold(func, v, in_slice, memo) for v in arg_vns[:2]]
        if len(vals) == 2 and all(v is not None for v in vals):
            a, b = vals
            if opcode == "INT_SUB":
                result = a - b
            elif opcode == "INT_MULT":
                result = a * b
            elif b:
                result = a // b
        elif not arg_vns and opcode == "INT_SUB" and len(const_inputs) >= 2:
            if const_inputs[0] is not None and const_inputs[1] is not None:
                result = const_inputs[0] - const_inputs[1]
    elif opcode == "MULTIEQUAL":
        known = [
            c for c in (_const_fold(func, v, in_slice, memo) for v in arg_vns) if c is not None
        ]
        result = max(known) if known else None
    memo[vn] = result
    return result


def resolve_variable_cap(decomp_dir, cap):
    """Concrete floor for a variable-size ``FieldCap``, or None.

    Slices the allocating function's size varnode (``size_vn``) and folds it to
    the concrete part: config reads drop out, program constants remain. The
    result is a *floor*, not the exact size — the true size is the folded value
    plus whatever the config path contributes (assumed >= the fallback arm).
    """
    if cap.size is not None or not cap.size_vn:
        return None
    func = _allocating_func(decomp_dir, cap.function_addr)
    if func is None:
        return None
    try:
        in_slice, _ = backward_slice(func, cap.size_vn)
    except SliceTooLarge:
        return None
    floor = _const_fold(func, cap.size_vn, in_slice, {})
    if floor is None or not 1 <= floor <= _SIZE_FLOOR_MAX:
        return None
    return floor
