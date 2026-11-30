"""Caller-site arg_types (schema v9) — struct type recovery.

Reads ``arg_types`` from caller CALL records to recover the struct type of a
callee's parameter.  Used by the unguarded-stores checker when the callee's own
varnode type annotation is too generic (e.g. ``u8 *``).
"""

from __future__ import annotations

from .callers import dest_param_index, find_caller_pcode, load_func

_PRIMITIVE_NAMES = frozenset(
    {
        "byte",
        "char",
        "double",
        "float",
        "int",
        "long",
        "short",
        "size_t",
        "ssize_t",
        "u8",
        "u16",
        "u32",
        "u64",
        "uint",
        "ulong",
        "undefined",
        "undefined1",
        "undefined2",
        "undefined4",
        "undefined8",
        "void",
        "bool",
        "uchar",
        "ushort",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
        "ptrdiff_t",
        "uintptr_t",
        "intptr_t",
        "wchar_t",
    }
)


def _parse_struct_type(type_str):
    """Extract struct name from a single-pointer type string, or ``None``.

    ``"mwifiex_ie_types_vendor_param_set *"`` → ``"mwifiex_ie_types_vendor_param_set"``
    ``"struct my_struct *"`` → ``"my_struct"``
    ``"const struct foo *"`` → ``"foo"``
    ``"u8 *"`` → ``None`` (primitive)
    ``"my_struct **"`` → ``None`` (double pointer)
    """
    if not type_str or type_str.count("*") != 1:
        return None
    name = type_str.replace("*", "").strip()
    # Strip C type qualifiers and 'struct' keyword
    for prefix in ("const ", "volatile ", "unsigned ", "signed ", "struct "):
        while name.startswith(prefix):
            name = name[len(prefix) :]
    name = name.strip()
    if not name or name in _PRIMITIVE_NAMES:
        return None
    return name


def caller_param_type(func, dest_vn, caller_ctx):
    """Struct type of a parameter from caller-site ``arg_types`` (schema v9).

    Looks up callers in the callgraph, reads ``arg_types`` from their CALL
    records, and returns the struct name when all callers agree.  Returns
    ``None`` when no callers exist, no ``arg_types`` are present, the type is
    primitive, or callers disagree.
    """
    if caller_ctx is None or dest_vn is None:
        return None
    idx = dest_param_index(func, dest_vn)
    if idx is None:
        return None
    callgraph = caller_ctx.get("callgraph")
    decomp_dir = caller_ctx.get("decomp_dir")
    if not callgraph or not decomp_dir:
        return None

    caller_addrs = callgraph.get(func.entry, [])
    if not caller_addrs:
        return None

    types_seen: set[str] = set()
    for caller_addr in caller_addrs:
        pcode_path = find_caller_pcode(decomp_dir, [caller_addr]).get(caller_addr)
        if pcode_path is None:
            continue
        caller = load_func(pcode_path)
        if caller is None:
            continue
        for call in caller.calls:
            if call.get("callee_addr") != func.entry:
                continue
            arg_types = call.get("arg_types", [])
            if idx >= len(arg_types):
                continue
            parsed = _parse_struct_type(arg_types[idx])
            if parsed is not None:
                types_seen.add(parsed)

    if len(types_seen) == 1:
        return types_seen.pop()
    return None
