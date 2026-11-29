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
    arch="",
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
        "ops": list(ops),
        "varnodes": list(varnodes),
        "blocks": list(blocks),
        "calls": list(calls),
        "locals": list(locals_),
        "rodata": [],
    }


def calls(specs):
    """specs: list of (seq, callee, [args]) or (seq, callee, [args], [arg_types])."""
    out = []
    for item in specs:
        if len(item) == 4:
            s, c, a, at = item
            out.append({"seq": s, "callee": c, "args": a, "arg_types": at})
        else:
            s, c, a = item
            out.append({"seq": s, "callee": c, "args": a})
    return out


def call_with_addr(seq, callee, args, callee_addr, arg_types=None):
    """Single call dict with callee_addr (for interprocedural tests)."""
    d = {"seq": seq, "callee": callee, "args": args, "callee_addr": callee_addr}
    if arg_types is not None:
        d["arg_types"] = arg_types
    return d
