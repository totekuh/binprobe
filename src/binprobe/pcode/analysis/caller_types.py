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
    records, and returns the struct name only when **every** caller-site
    argument resolves to that same struct.  A caller-site arg that does not
    resolve to it — a primitive, a missing/unparseable ``arg_types`` entry, or
    a *different* struct — is genuine disagreement and yields ``None``.

    Returning a struct name on partial agreement would inflate the inferred
    buffer capacity (a struct is typically larger than a primitive buffer) and
    could suppress a real overflow, so disagreement must be conservative.

    Returns ``None`` when no callers exist, no call sites are found, any
    caller-site arg fails to resolve to the shared struct, or callers disagree.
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

    # Collect the resolved struct name (or ``None``) for every call site that
    # targets this function.  A single unresolved site is a disagreement.
    resolved: set[str | None] = set()
    saw_call_site = False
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
            saw_call_site = True
            arg_types = call.get("arg_types", [])
            if idx >= len(arg_types):
                resolved.add(None)
                continue
            resolved.add(_parse_struct_type(arg_types[idx]))

    if not saw_call_site:
        return None
    if len(resolved) == 1:
        # Unanimous: a single struct name, or a single ``None`` (all primitive).
        return next(iter(resolved))
    return None
