"""Load one ``*.pcode.json`` (schema_version 7-10) into an indexed model.

The exporter emits one JSON object per function with keys: ``schema_version``,
``function``, ``entry``, ``arch``, ``body_ranges``, ``ops``, ``varnodes``,
``blocks``, ``calls``, ``locals``, ``rodata``.

Confirmed shapes this loader relies on:
- ``ops`` is in program order and ``ops[i]["seq"] == i``.
- An op input is either a varnode ref ``{"vn","size","space"[,"addr"]}`` or an
  inlined constant ``{"const","size"}`` (no ``vn``).
- A CALL op's ``inputs[0]`` is the call target; ``calls[].args`` has it stripped.
- Addresses are bare hex strings with no ``0x`` prefix.
- Dominance is NOT precomputed; ``block.ops`` is not sorted by seq.
"""

import json
import re
from dataclasses import dataclass, field

_PLT_PREFIX_RE = re.compile(r"^[0-9a-f]+\.got\d*\.plt_pic\d+\.")


def _normalize_callee(name):
    """Strip Ghidra GOT/PLT prefixes from callee names.

    PowerPC PIC32 shared libraries produce callee names like
    ``00008000.got2.plt_pic32.pread`` instead of ``pread``.
    """
    return _PLT_PREFIX_RE.sub("", name) if name else name


def _normalize_calls(calls):
    """Normalize callee names in call dicts."""
    for call in calls:
        callee = call.get("callee")
        if callee:
            call["callee"] = _normalize_callee(callee)
    return calls


def input_vn(inp):
    """Varnode id of an op/call input, or None if it is an inlined constant."""
    return inp.get("vn")


def input_const(inp):
    """Constant value of an op/call input, or None if it is a varnode ref."""
    return inp.get("const")


def first_input_vn(op):
    """Varnode id of first input, or None. Safe for ops with no inputs."""
    inputs = op.get("inputs")
    return input_vn(inputs[0]) if inputs else None


def op_output_vn(op):
    out = op.get("output")
    return out.get("vn") if out else None


@dataclass
class Func:
    name: str
    entry: str
    arch: str
    schema_version: int
    ops: list  # raw op dicts, indexable by seq
    varnodes: dict  # vn id -> varnode dict
    blocks: list  # raw block dicts
    blocks_by_id: dict  # block id -> block dict
    calls: list  # raw call dicts
    locals: list  # raw local dicts
    rodata: dict  # addr (hex str) -> value (int)
    defmap: dict = field(default_factory=dict)  # output vn -> defining seq
    block_of_seq: dict = field(default_factory=dict)  # seq -> block id
    path: str = ""

    @classmethod
    def load(cls, path):
        with open(path) as fh:
            d = json.load(fh)
        return cls.from_dict(d, path=str(path))

    _SUPPORTED_SCHEMAS = {7, 8, 9, 10}

    @classmethod
    def from_dict(cls, d, path=""):
        # Validate the invariants the whole loader relies on, loudly — a silent
        # wrong-but-plausible Func (empty ops, mis-numbered seqs, a future schema
        # read with v7 shapes) is worse than a hard failure the caller surfaces.
        schema = d.get("schema_version", 0)
        if schema not in cls._SUPPORTED_SCHEMAS:
            raise ValueError(
                f"unsupported schema_version {schema!r} "
                f"(supported: {cls._SUPPORTED_SCHEMAS}); path={path}"
            )
        if "ops" not in d:
            raise ValueError(f"pcode JSON missing required 'ops' key; path={path}")
        ops = d["ops"]
        if not isinstance(ops, list):
            raise ValueError(
                f"pcode JSON 'ops' must be a list, got {type(ops).__name__}; path={path}"
            )
        for i, o in enumerate(ops):
            if o.get("seq") != i:
                raise ValueError(
                    f"ops[{i}].seq == {o.get('seq')!r}, expected {i} "
                    f"(the seq == index invariant is broken); path={path}"
                )

        # Untrusted decompiler JSON: validate the sub-records the same way as
        # ops above — a malformed entry raises a clear ValueError with context
        # rather than a raw KeyError/TypeError from an unchecked subscript.
        varnodes = {}
        for v in d.get("varnodes", []):
            if not isinstance(v, dict) or "vn" not in v:
                raise ValueError(f"malformed varnode entry {v!r} (missing 'vn'); path={path}")
            varnodes[v["vn"]] = v

        blocks = d.get("blocks", [])
        if not isinstance(blocks, list):
            raise ValueError(
                f"pcode JSON 'blocks' must be a list, got {type(blocks).__name__}; path={path}"
            )
        blocks_by_id = {}
        for b in blocks:
            if not isinstance(b, dict) or "block" not in b:
                raise ValueError(f"malformed block entry {b!r} (missing 'block'); path={path}")
            blocks_by_id[b["block"]] = b

        rodata = {}
        for r in d.get("rodata", []):
            if not isinstance(r, dict) or "addr" not in r or "value" not in r:
                raise ValueError(
                    f"malformed rodata entry {r!r} (missing 'addr'/'value'); path={path}"
                )
            rodata[r["addr"]] = r["value"]

        defmap = {}
        for op in ops:
            vn = op_output_vn(op)
            if vn is not None:
                defmap[vn] = op["seq"]

        block_of_seq = {}
        for b in blocks:
            for seq in b.get("ops", []):
                block_of_seq[seq] = b["block"]

        entry = d.get("entry", "")
        if not entry:
            raise ValueError(f"pcode file missing 'entry' address; path={path}")
        arch = d.get("arch", "")
        if not arch:
            raise ValueError(f"pcode file missing 'arch' string; path={path}")

        return cls(
            name=d.get("function", ""),
            entry=entry,
            arch=arch,
            schema_version=d.get("schema_version", 0),
            ops=ops,
            varnodes=varnodes,
            blocks=blocks,
            blocks_by_id=blocks_by_id,
            calls=_normalize_calls(d.get("calls", [])),
            locals=d.get("locals", []),
            rodata=rodata,
            defmap=defmap,
            block_of_seq=block_of_seq,
            path=path,
        )

    def op(self, seq):
        """Op at a sequence id (ops[seq] holds for schema v7-10)."""
        return self.ops[seq]

    def def_op(self, vn):
        """Op that defines varnode ``vn``, or None if it has no in-function def."""
        seq = self.defmap.get(vn)
        return self.ops[seq] if seq is not None else None

    def varnode_size(self, vn):
        v = self.varnodes.get(vn)
        return v.get("size") if v else None

    def highvar(self, vn):
        v = self.varnodes.get(vn)
        return v.get("highvar", "") if v else ""

    def storage(self, vn):
        """Storage dict for varnode ``vn``, or empty dict if unknown."""
        v = self.varnodes.get(vn)
        return v.get("storage") or {} if v else {}
