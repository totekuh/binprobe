"""Unit tests for unguarded_stores.check_unguarded_stores."""

import json

from binprobe.pcode.analysis.caller_types import _parse_struct_type, caller_param_type
from binprobe.pcode.analysis.struct_map import StructMap
from binprobe.pcode.solving.unguarded_stores import check_unguarded_stores

from .._pcode_builders import blk, const, mkfunc, op, vn

PARAM_BUF = {
    "vn": "vbuf",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}
PARAM_SRC = {
    "vn": "vsrc",
    "highvar": "param_2",
    "storage": {"description": "RSI:8", "kind": "register", "register": "RSI"},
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
    }
}


def _smap():
    return StructMap(SAMPLE_STRUCTS)


def _write_caller_pcode(tmp_path, addr, callee_addr, arg_types=None):
    """Write minimal caller pcode JSON to tmp_path/functions/<addr>_caller.pcode.json."""
    funcs_dir = tmp_path / "functions"
    funcs_dir.mkdir(exist_ok=True)
    call_record = {
        "seq": 0,
        "op": "CALL",
        "callee": "callee_func",
        "callee_addr": callee_addr,
        "args": [{"vn": "ca0", "size": 8}],
    }
    if arg_types is not None:
        call_record["arg_types"] = arg_types
    data = {
        "schema_version": 9,
        "function": "caller_func",
        "entry": addr,
        "arch": "",
        "ops": [{"seq": 0, "op": "CALL", "inputs": [], "addr": "5000"}],
        "varnodes": [],
        "blocks": [],
        "calls": [call_record],
        "locals": [],
        "rodata": [],
    }
    path = funcs_dir / f"{addr}_caller.pcode.json"
    path.write_text(json.dumps(data))
    return path


class TestCheckUnguardedStores:
    def test_basic_unguarded(self):
        """STOREs at param+offsets, LOAD-derived length, struct_map cap, no guard."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
                op(7, "INT_ADD", out="vd4", ins=[vn("vbuf"), const(200)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 8)], addr="a4"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 1
        c = cands[0]
        assert c["function"] == "t"
        assert c["guard_type"] == "none"
        assert c["z3_status"] == "not_applicable"
        assert c["alloc_size"] == 50
        assert c["sink"] == "inlined_memcpy"

    def test_guarded_no_finding(self):
        """CBRANCH constraining length with constant >= GUARD_MIN → no finding."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen"), const(64)]),
                op(2, "CBRANCH", ins=[const(0x200, 8), vn("vcmp")], addr="a1"),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a2"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a3"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a4"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2], start="100"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="200"),
                blk(2, [0], [], [], start="300"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_too_few_stores(self):
        """Only 2 STOREs — below threshold, not an inlined memcpy."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen")], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(100)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 4)], addr="a2"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_no_capacity_no_finding(self):
        """STOREs exist but struct_map has no matching type → no finding."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(9999)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen")], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(9998)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(9997)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_no_load_derived_length(self):
        """STOREs with only constant offsets, no LOAD-derived length → no finding."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(1, "STORE", ins=[const(433, 8), vn("vd1"), const(0, 8)], addr="a0"),
                op(2, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(100)]),
                op(3, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 4)], addr="a1"),
                op(4, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(200)]),
                op(5, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a2"),
            ],
            varnodes=[PARAM_BUF],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 0

    def test_no_struct_map_uses_field_gap(self):
        """Without struct_map, falls back to struct_field_capacity gap."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(100)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(200)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=None)
        assert len(cands) == 1
        assert cands[0]["alloc_size"] == 100
        assert "100..200" in cands[0]["alloc_call"]


# ---------------------------------------------------------------------------
# _parse_struct_type
# ---------------------------------------------------------------------------


class TestParseStructType:
    def test_struct_pointer(self):
        assert _parse_struct_type("test_struct *") == "test_struct"

    def test_double_pointer(self):
        assert _parse_struct_type("test_struct **") == "test_struct"

    def test_primitive_u8(self):
        assert _parse_struct_type("u8 *") is None

    def test_primitive_void(self):
        assert _parse_struct_type("void *") is None

    def test_primitive_int(self):
        assert _parse_struct_type("int *") is None

    def test_no_star(self):
        assert _parse_struct_type("test_struct") is None

    def test_empty(self):
        assert _parse_struct_type("") is None

    def test_none(self):
        assert _parse_struct_type(None) is None


# ---------------------------------------------------------------------------
# caller_param_type
# ---------------------------------------------------------------------------


class TestCallerParamType:
    def test_returns_struct_from_arg_types(self, tmp_path):
        """Caller CALL record has arg_types with struct pointer → struct name."""
        f = mkfunc(
            entry="00002000",
            ops=[
                op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0"),
            ],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["test_struct *"])
        ctx = {"callgraph": {"00002000": ["00003000"]}, "decomp_dir": str(tmp_path)}
        assert caller_param_type(f, "vbuf", ctx) == "test_struct"

    def test_returns_none_no_arg_types(self, tmp_path):
        """Caller has no arg_types field → None."""
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=None)
        ctx = {"callgraph": {"00002000": ["00003000"]}, "decomp_dir": str(tmp_path)}
        assert caller_param_type(f, "vbuf", ctx) is None

    def test_returns_none_no_callers(self):
        """Empty callgraph → None."""
        f = mkfunc(entry="00002000", ops=[], varnodes=[PARAM_BUF])
        ctx = {"callgraph": {}, "decomp_dir": "/nonexistent"}
        assert caller_param_type(f, "vbuf", ctx) is None

    def test_returns_none_primitive_type(self, tmp_path):
        """arg_types has 'u8 *' → None."""
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["u8 *"])
        ctx = {"callgraph": {"00002000": ["00003000"]}, "decomp_dir": str(tmp_path)}
        assert caller_param_type(f, "vbuf", ctx) is None

    def test_returns_none_callers_disagree(self, tmp_path):
        """Two callers with different struct types → None."""
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["struct_a *"])
        # Second caller at different address
        funcs_dir = tmp_path / "functions"
        call2 = {
            "seq": 0,
            "op": "CALL",
            "callee": "callee_func",
            "callee_addr": "00002000",
            "args": [{"vn": "ca0", "size": 8}],
            "arg_types": ["struct_b *"],
        }
        data2 = {
            "schema_version": 9,
            "function": "caller2",
            "entry": "00004000",
            "arch": "",
            "ops": [{"seq": 0, "op": "CALL", "inputs": [], "addr": "6000"}],
            "varnodes": [],
            "blocks": [],
            "calls": [call2],
            "locals": [],
            "rodata": [],
        }
        (funcs_dir / "00004000_caller2.pcode.json").write_text(json.dumps(data2))
        ctx = {
            "callgraph": {"00002000": ["00003000", "00004000"]},
            "decomp_dir": str(tmp_path),
        }
        assert caller_param_type(f, "vbuf", ctx) is None

    def test_returns_none_dest_not_param(self, tmp_path):
        """Dest varnode is not a parameter → None."""
        not_param = {
            "vn": "vlocal",
            "highvar": "local_10",
            "storage": {"description": "Stack[-0x10]:8", "kind": "stack"},
        }
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vlocal"), const(0, 4)], addr="a0")],
            varnodes=[not_param],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["test_struct *"])
        ctx = {"callgraph": {"00002000": ["00003000"]}, "decomp_dir": str(tmp_path)}
        assert caller_param_type(f, "vlocal", ctx) is None

    def test_returns_none_no_caller_ctx(self):
        """caller_ctx is None → None."""
        f = mkfunc(entry="00002000", ops=[], varnodes=[PARAM_BUF])
        assert caller_param_type(f, "vbuf", None) is None


# ---------------------------------------------------------------------------
# Integration: full check_unguarded_stores with caller arg_types
# ---------------------------------------------------------------------------

PARAM_BUF_U8 = {
    "vn": "vbuf",
    "highvar": "param_1",
    "type": "u8 *",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}


class TestCheckUnguardedStoresCallerType:
    def test_caller_type_bypasses_infer_type(self, tmp_path):
        """Varnode type is u8*, caller provides struct type → correct capacity."""
        f = mkfunc(
            entry="00002000",
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
                op(7, "INT_ADD", out="vd4", ins=[vn("vbuf"), const(200)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 8)], addr="a4"),
            ],
            varnodes=[PARAM_BUF_U8, PARAM_SRC],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["test_struct *"])
        ctx = {"callgraph": {"00002000": ["00003000"]}, "decomp_dir": str(tmp_path)}
        cands = check_unguarded_stores(f, struct_map=_smap(), caller_ctx=ctx)
        assert len(cands) == 1
        assert cands[0]["alloc_size"] == 50
        assert "test_struct" in cands[0]["alloc_call"]

    def test_no_caller_ctx_falls_back(self):
        """Without caller_ctx, existing behavior unchanged (infer_type path)."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
                op(7, "INT_ADD", out="vd4", ins=[vn("vbuf"), const(200)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 8)], addr="a4"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=_smap())
        assert len(cands) == 1
        assert cands[0]["alloc_size"] == 50
