"""Cross-function caller lookup via callgraph.json.

Loads the binary-wide call graph emitted by ghidra-decomp and provides
caller resolution for interprocedural capacity recovery.
"""

import logging
from pathlib import Path

from ...confidence import Confidence
from ..ir.model import Func, input_const, input_vn
from .alloc_map import pick_field_cap, resolve_variable_cap
from .call_chain import read_callgraph_json
from .dataflow import OFFSET_OPS, TRANSPARENT_OPS, backward_slice, resolve_const
from .pointers import dest_fields, resolve_pointer

log = logging.getLogger(__name__)


def load_callgraph(decomp_dir):
    """Load callgraph.json, return ``{callee_addr: [caller_addr, ...]}``.

    Returns None when the file does not exist. Addresses stay ghidra-native
    (zero-padded) to match ``func.entry`` / ``callee_addr`` and file prefixes.
    """
    cg = read_callgraph_json(decomp_dir)
    if cg is None:
        return None
    by_callee: dict[str, list[str]] = {}
    for _addr, entry in cg.items():
        if not isinstance(entry, dict):
            continue
        for caller in entry.get("called_by", []):
            callee_addr = entry.get("address")
            caller_addr = caller.get("address")
            if callee_addr and caller_addr:
                by_callee.setdefault(callee_addr, []).append(caller_addr)
    log.debug("callgraph: %d functions with callers", len(by_callee))
    return by_callee


def find_caller_pcode(decomp_dir, caller_addrs):
    """Find pcode files for caller addresses. Returns ``{addr: Path}``."""
    funcs_dir = Path(decomp_dir) / "functions"
    if not funcs_dir.exists():
        return {}
    result = {}
    need = set(caller_addrs)
    for pf in funcs_dir.glob("*.pcode.json"):
        prefix = pf.name.split("_")[0]
        if prefix in need:
            result[prefix] = pf
            need.discard(prefix)
            if not need:
                break
    return result


_FUNC_CACHE_CAP = 512  # bounded per process (spawn workers each have their own)
_func_cache: dict = {}


def load_func(path):
    """Cached ``Func.load`` for caller frames (callgraph walks get repetitive)."""
    key = str(path)
    cached = _func_cache.get(key)
    if cached is None:
        try:
            cached = Func.load(path)
        except (ValueError, KeyError, OSError):
            log.debug("failed to load caller pcode %s", path, exc_info=True)
            cached = False
        if len(_func_cache) >= _FUNC_CACHE_CAP:
            _func_cache.pop(next(iter(_func_cache)))  # FIFO evict (insertion order)
        _func_cache[key] = cached
    return cached or None


_PTR_TRANSPARENT = TRANSPARENT_OPS | {"MULTIEQUAL", "INDIRECT"}
_PTR_ADDSUB = OFFSET_OPS


def base_varnode(func, vn, _depth=0):
    """Root varnode a pointer is based on (folding transparent + add/sub).

    Mirrors :func:`pointers.resolve_pointer` but yields the base *varnode* so
    its storage kind can be inspected. Returns None when the base is produced
    by a LOAD/CALL/etc (no simple backing varnode).
    """
    if vn is None or _depth > 64:
        return None
    # A parameter varnode IS the root even when SSA gives it a defining op
    # (INDIRECT re-materialisation, MULTIEQUAL phi across loop iterations).
    # Without this check the chain cycles: param → INDIRECT → MULTIEQUAL → param.
    hv = func.highvar(vn)
    if hv.startswith("param_"):
        return vn
    op = func.def_op(vn)
    if op is None:
        return vn  # root: parameter / global / stack slot, no in-function def
    oc = op.get("op")
    inputs = op.get("inputs", [])
    if oc in _PTR_TRANSPARENT and inputs:
        return base_varnode(func, input_vn(inputs[0]), _depth + 1)
    if oc in _PTR_ADDSUB:
        vns = [input_vn(i) for i in inputs]
        consts = [input_const(i) for i in inputs]
        if len(inputs) >= 2 and vns[0] is not None and consts[1] is not None:
            return base_varnode(func, vns[0], _depth + 1)
        if len(inputs) >= 2 and vns[1] is not None and consts[0] is not None:
            return base_varnode(func, vns[1], _depth + 1)
        if vns and vns[0] is not None:
            return base_varnode(func, vns[0], _depth + 1)
    return None


def dest_param_index(func, dest_vn):
    """If dest traces to a function parameter, return its 0-based index, else None."""
    base = base_varnode(func, dest_vn)
    if base is None:
        return None
    hv = func.highvar(base)
    if not hv.startswith("param_"):
        return None
    try:
        return int(hv.split("_")[1]) - 1
    except (IndexError, ValueError):
        return None


def dest_param_offset(func, dest_vn):
    """Constant offset added to the base parameter pointer, or 0."""
    _, offset = resolve_pointer(func, dest_vn)
    return offset


def param_candidates(func, dest_vn):
    """``{(param_index, write_offset)}`` the destination may trace to.

    Combines the def-chain walk (:func:`dest_param_index`) with the slice-based
    field scan (:func:`dest_fields`): register churn and stack spills break the
    def chain, but the slice still loads the buffer from a param base, and
    spurious param bases (va_list save areas) simply miss in the caller walk.
    """
    out = set()
    idx = dest_param_index(func, dest_vn)
    if idx is not None:
        out.add((idx, dest_param_offset(func, dest_vn)))
    for base_key, offset in dest_fields(func, dest_vn):
        label = base_key.split("/")[0] if base_key else ""
        if not label.startswith("param_"):
            continue
        try:
            out.add((int(label.split("_")[1]) - 1, offset))
        except (IndexError, ValueError):
            continue
    return out


_MAX_FRAMES = 3


def _resolve_deref_local(caller, arg_vn):
    """If *arg_vn* is ``&local`` (PTRSUB of SP), return the vns the local was COPY'd from.

    This bridges one level of pointer indirection: the callee receives ``&p``,
    the analysis needs what ``p`` was set to.  Returns the COPY *sources* (the
    right-hand side), not the local's own SSA versions.
    """
    op = caller.def_op(arg_vn)
    if not op or op.get("op") != "PTRSUB":
        return []
    inputs = op.get("inputs", [])
    neg_off = input_const(inputs[1]) if len(inputs) > 1 else None
    if neg_off is None:
        return []
    # Sign-extend: 32-bit targets encode negative stack offsets as unsigned.
    byte_size = inputs[1].get("size", 4) if len(inputs) > 1 else 4
    bits = byte_size * 8
    mask = (1 << bits) - 1
    neg_off = neg_off & mask
    if neg_off & (1 << (bits - 1)):
        neg_off -= 1 << bits
    if neg_off >= 0:
        return []
    stack_off = neg_off
    sources = []
    for vn_name, info in caller.varnodes.items():
        if info.get("storage", {}).get("stack_offset") != stack_off:
            continue
        inner_op = caller.def_op(vn_name)
        if not inner_op or inner_op.get("op") != "COPY":
            continue
        src = input_vn(inner_op.get("inputs", [{}])[0]) if inner_op.get("inputs") else None
        if src and src not in sources:
            sources.append(src)
    return sources


def caller_param_capacity(func, dest_vn, caller_ctx, field_caps=None, depth=_MAX_FRAMES):
    """Interprocedural capacity for a destination that traces to a parameter.

    Walks up the callgraph from ``func`` (bounded by ``depth`` frames,
    cycle-safe). For every call site passing the dest param down, capacity can
    come from: (a) the caller's stack local, (b) a struct field the argument is
    loaded from (matched against the alloc map), or (c) the caller's own
    parameter (recurse one frame up). Returns the first hit, or None.
    """
    if caller_ctx is None or dest_vn is None:
        return None
    callgraph = caller_ctx.get("callgraph")
    decomp_dir = caller_ctx.get("decomp_dir")
    if not callgraph or not decomp_dir:
        return None
    return _walk_frames(func, func.entry, dest_vn, callgraph, decomp_dir, field_caps, depth, set())


def _walk_frames(frame, frame_addr, dest_vn, callgraph, decomp_dir, field_caps, depth, visited):
    if depth <= 0 or frame_addr in visited:
        return None
    visited = visited | {frame_addr}
    candidates = param_candidates(frame, dest_vn)
    if not candidates:
        return None
    for idx, write_off in sorted(candidates):
        for caller_addr in callgraph.get(frame_addr, []):
            pcode_path = find_caller_pcode(decomp_dir, [caller_addr]).get(caller_addr)
            if pcode_path is None:
                continue
            caller = load_func(pcode_path)
            if caller is None:
                continue
            for call in caller.calls:
                if call.get("callee_addr") != frame_addr:
                    continue
                args = call.get("args", [])
                if idx >= len(args):
                    continue
                arg_vn = args[idx].get("vn")
                if arg_vn is None:
                    continue
                hit = _arg_capacity(caller, arg_vn, write_off, idx, field_caps, decomp_dir)
                if hit is not None:
                    return hit
                # the argument is itself the caller's parameter: one frame up
                up = _walk_frames(
                    caller,
                    caller_addr,
                    arg_vn,
                    callgraph,
                    decomp_dir,
                    field_caps,
                    depth - 1,
                    visited,
                )
                if up is not None:
                    return up
                # Deref: arg is &local — trace what the local was assigned
                # from and recurse with that value (one pointer dereference).
                for src in _resolve_deref_local(caller, arg_vn):
                    up = _walk_frames(
                        caller,
                        caller_addr,
                        src,
                        callgraph,
                        decomp_dir,
                        field_caps,
                        depth - 1,
                        visited,
                    )
                    if up is not None:
                        return up
    return None


def _usable(size, write_off):
    return size - write_off if write_off >= 0 else size


def _is_stack_arg(caller, arg_vn):
    """True only if the argument is actually based on a stack slot.

    A negative constant alone in the argument slice is not a stack reference —
    e.g. ``PTRSUB(v, -48)`` is a byte displacement. The base varnode's storage
    must be a stack slot for the stack-local tier to apply.
    """
    base = base_varnode(caller, arg_vn)
    if base is None:
        return False
    storage = caller.storage(base)
    return storage.get("kind") == "stack"


def _arg_capacity(caller, arg_vn, write_off, idx, field_caps, decomp_dir):
    """Capacity behind one caller argument: stack local or alloc-map field."""
    arg_slice, arg_consts = backward_slice(caller, arg_vn)
    # Sign-extend constants via arch pointer width (negative offsets are unsigned).
    ptr_w = 32
    for part in caller.arch.split(":"):
        if part.isdigit():
            ptr_w = int(part)
            break
    sign_bit = 1 << (ptr_w - 1)
    full = 1 << ptr_w

    def _signed(c):
        if c >= sign_bit and c < full:
            return c - full
        return c

    stack_offset = next(
        (_signed(c) for c in arg_consts if isinstance(c, int) and _signed(c) < 0),
        None,
    )
    if stack_offset is not None and _is_stack_arg(caller, arg_vn):
        for loc in caller.locals:
            stor = loc.get("storage", {})
            if stor.get("kind") != "stack":
                continue
            loc_off = stor.get("stack_offset")
            if loc_off != stack_offset:
                continue
            loc_size = loc.get("size", 0)
            arr = loc.get("array") or {}
            if arr.get("elem_size") and arr.get("count"):
                loc_size = arr["elem_size"] * arr["count"]
            usable = _usable(loc_size, write_off)
            if loc_size > 0 and usable > 0:
                detail = (
                    f"{loc.get('name', '?')}[{loc_size}] @{caller.name}"
                    f" [caller stack, param {idx}, offset {write_off}]"
                )
                return usable, "stack", Confidence.medium, detail

    if field_caps:
        for _base_key, offset in dest_fields(caller, arg_vn):
            matches = field_caps.get(offset, [])
            pick = pick_field_cap(matches)
            if pick is not None:
                usable = _usable(pick.size, write_off)
                if usable > 0:
                    detail = (
                        f"{pick.detail} [cross-func @field+{offset},"
                        f" caller param {idx}, offset {write_off}]"
                    )
                    return usable, "heap", Confidence.medium, detail
            for var in (m for m in matches if m.size is None):
                floor = resolve_variable_cap(decomp_dir, var)
                if floor is not None:
                    usable = _usable(floor, write_off)
                    if usable > 0:
                        detail = (
                            f"{var.detail} -> {floor} [size floor"
                            f" @field+{offset}, caller param {idx}, offset {write_off}]"
                        )
                        return usable, "heap", Confidence.medium, detail
    return None


def caller_arg_constants(func, vn, caller_ctx, max_callers=16):
    """Constants all callers pass for the param *vn* traces to, or None."""
    if caller_ctx is None or vn is None:
        return None
    idx = dest_param_index(func, vn)
    if idx is None:
        return None
    callgraph = caller_ctx.get("callgraph")
    decomp_dir = caller_ctx.get("decomp_dir")
    if not callgraph or not decomp_dir:
        return None
    caller_addrs = callgraph.get(func.entry, [])
    if not caller_addrs or len(caller_addrs) > max_callers:
        return None
    consts: set[int] = set()
    pcode_map = find_caller_pcode(decomp_dir, caller_addrs)
    for addr in caller_addrs:
        path = pcode_map.get(addr)
        if path is None:
            return None
        caller = load_func(path)
        if caller is None:
            return None
        found_site = False
        for call in caller.calls:
            if call.get("callee_addr") != func.entry:
                continue
            args = call.get("args", [])
            if idx >= len(args):
                return None
            c = input_const(args[idx])
            if c is None:
                av = input_vn(args[idx])
                c = resolve_const(caller, av) if av else None
            if c is None:
                return None
            consts.add(c)
            found_site = True
        if not found_site:
            return None
    return consts if consts else None
