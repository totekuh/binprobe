"""Shared in-memory builders for the pcode unit tests.

Not a test module (the leading underscore keeps pytest from collecting it); the
``test_pcode_*`` files import these helpers to construct ``Func`` objects without
a binary, Ghidra or Docker. Kept in one place so the builder shapes (the schema-v7
dict layout, the ``succ = [false_edge, true_edge]`` convention) stay consistent
across the split test files.
"""

from binprobe.pcode.ir.model import Func

FIELD = ("param_1/a0:4", 0xE018)  # a struct field at param_1 + 0xe018

# A base param varnode so resolve_pointer yields a stable (highvar/storage) key.
A0 = {
    "vn": "a0",
    "highvar": "param_1",
    "storage": {"description": "a0:4", "kind": "register"},
}


def vn(v, size=None):
    d = {"vn": v}
    if size is not None:
        d["size"] = size
    return d


def const(c, size=4):
    return {"const": c, "size": size}


def op(seq, opc, out=None, ins=(), addr=None):
    d = {"seq": seq, "op": opc, "inputs": [dict(i) for i in ins]}
    if out is not None:
        d["output"] = {"vn": out}
    if addr is not None:
        d["addr"] = addr
    return d


def blk(bid, pred, succ, ops, start=None):
    # succ is ordered [false_edge, true_edge] (Ghidra's out-edge convention: out
    # 0 is the condition-false successor, out 1 the condition-true successor).
    b = {"block": bid, "pred": pred, "succ": succ, "ops": ops}
    if start is not None:
        b["start"] = start
    return b


def mkfunc(
    ops=(),
    blocks=(),
    calls=(),
    locals=(),
    varnodes=(),
    entry="00001000",
    arch="test",
):
    return Func.from_dict(
        {
            "schema_version": 7,
            "function": "t",
            "entry": entry,
            "arch": arch,
            "ops": list(ops),
            "varnodes": list(varnodes),
            "blocks": list(blocks),
            "calls": list(calls),
            "locals": list(locals),
            "rodata": [],
        }
    )


def func_dict(name, ops=(), blocks=(), calls=(), varnodes=(), locals_=(), entry="00001000"):
    """Raw schema-v7 dict (what Func.load reads), for on-disk corpus tests."""
    return {
        "schema_version": 7,
        "function": name,
        "entry": entry,
        "arch": "test",
        "ops": list(ops),
        "varnodes": list(varnodes),
        "blocks": list(blocks),
        "calls": list(calls),
        "locals": list(locals_),
        "rodata": [],
    }


def calls(specs):
    """specs: list of (seq, callee, [args]) or (seq, callee, [args], [arg_types]).

    Each call dict gets ``has_no_return: False`` by default. Use
    :func:`noreturn_call` to build a call with ``has_no_return: True``.
    """
    out = []
    for item in specs:
        if len(item) == 4:
            s, c, a, at = item
            out.append({"seq": s, "callee": c, "args": a, "arg_types": at, "has_no_return": False})
        else:
            s, c, a = item
            out.append({"seq": s, "callee": c, "args": a, "has_no_return": False})
    return out


def noreturn_call(seq, callee, args):
    """Single call dict with ``has_no_return: True``."""
    return {"seq": seq, "callee": callee, "args": args, "has_no_return": True}


def call_with_addr(seq, callee, args, callee_addr, arg_types=None):
    """Single call dict with callee_addr (for interprocedural tests)."""
    d = {"seq": seq, "callee": callee, "args": args, "callee_addr": callee_addr}
    if arg_types is not None:
        d["arg_types"] = arg_types
    return d


PARAM_BUF = {
    "vn": "vbuf",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}
PARAM_LEN = {
    "vn": "vlen_param",
    "highvar": "param_2",
    "storage": {"description": "RSI:8", "kind": "register", "register": "RSI"},
}
PARAM_SRC = {
    "vn": "vsrc",
    "highvar": "param_3",
    "storage": {"description": "RDX:8", "kind": "register", "register": "RDX"},
}

SAMPLE_STRUCTS = {
    "test_struct": {
        "size": 256,
        "fields": [
            {"offset": 0, "name": "header", "size": 4, "type": "u32"},
            {"offset": 4, "name": "buf", "size": 50, "type": "u8[50]"},
            {"offset": 54, "name": "next_field", "size": 8, "type": "ptr"},
            {"offset": 100, "name": "flags", "size": 4, "type": "u32"},
            {"offset": 200, "name": "tail", "size": 8, "type": "u64"},
        ],
    },
    "padding_struct_a": {
        "size": 512,
        "fields": [
            {"offset": 0, "name": "magic", "size": 4, "type": "u32"},
            {"offset": 256, "name": "data", "size": 128, "type": "buf"},
        ],
    },
    "padding_struct_b": {
        "size": 1024,
        "fields": [
            {"offset": 0, "name": "version", "size": 4, "type": "u32"},
            {"offset": 512, "name": "payload", "size": 256, "type": "buf"},
        ],
    },
}


def make_smap():
    from binprobe.pcode.analysis.struct_map import StructMap

    return StructMap(SAMPLE_STRUCTS)
