"""Unit tests for caller_types._parse_struct_type and caller_param_type."""

import json

from binprobe.pcode.analysis.caller_types import _parse_struct_type, caller_param_type

from .._pcode_builders import PARAM_BUF, const, mkfunc, op, vn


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
        "arch": "test",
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


class TestParseStructType:
    def test_struct_pointer(self):
        assert _parse_struct_type("test_struct *") == "test_struct"

    def test_double_pointer(self):
        assert _parse_struct_type("test_struct **") is None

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


class TestCallerParamType:
    def test_returns_struct_from_arg_types(self, tmp_path):
        """Caller CALL record has arg_types with struct pointer -> struct name."""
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
        """Caller has no arg_types field -> None."""
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=None)
        ctx = {"callgraph": {"00002000": ["00003000"]}, "decomp_dir": str(tmp_path)}
        assert caller_param_type(f, "vbuf", ctx) is None

    def test_returns_none_no_callers(self):
        """Empty callgraph -> None."""
        f = mkfunc(entry="00002000", ops=[], varnodes=[PARAM_BUF])
        ctx = {"callgraph": {}, "decomp_dir": "/nonexistent"}
        assert caller_param_type(f, "vbuf", ctx) is None

    def test_returns_none_primitive_type(self, tmp_path):
        """arg_types has 'u8 *' -> None."""
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["u8 *"])
        ctx = {"callgraph": {"00002000": ["00003000"]}, "decomp_dir": str(tmp_path)}
        assert caller_param_type(f, "vbuf", ctx) is None

    def test_returns_none_callers_disagree(self, tmp_path):
        """Two callers with different struct types -> None."""
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["struct_a *"])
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
            "arch": "test",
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

    def test_returns_none_mixed_struct_and_primitive(self, tmp_path):
        """One caller passes 'struct_a *', another passes a primitive -> None.

        Partial agreement must not inflate capacity to the struct size (which
        could suppress a real overflow), so a primitive caller is genuine
        disagreement.
        """
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["struct_a *"])
        funcs_dir = tmp_path / "functions"
        call2 = {
            "seq": 0,
            "op": "CALL",
            "callee": "callee_func",
            "callee_addr": "00002000",
            "args": [{"vn": "ca0", "size": 8}],
            "arg_types": ["u8 *"],  # primitive: no struct resolved
        }
        data2 = {
            "schema_version": 9,
            "function": "caller2",
            "entry": "00004000",
            "arch": "test",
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

    def test_returns_none_struct_and_missing_argtype(self, tmp_path):
        """One caller has the struct type, another omits arg_types -> None."""
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["struct_a *"])
        funcs_dir = tmp_path / "functions"
        call2 = {
            "seq": 0,
            "op": "CALL",
            "callee": "callee_func",
            "callee_addr": "00002000",
            "args": [{"vn": "ca0", "size": 8}],
            # no arg_types field
        }
        data2 = {
            "schema_version": 9,
            "function": "caller2",
            "entry": "00004000",
            "arch": "test",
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

    def test_returns_struct_all_callers_same(self, tmp_path):
        """Two callers both pass the same struct -> that struct name."""
        f = mkfunc(
            entry="00002000",
            ops=[op(0, "STORE", ins=[const(433, 8), vn("vbuf"), const(0, 4)], addr="a0")],
            varnodes=[PARAM_BUF],
        )
        _write_caller_pcode(tmp_path, "00003000", "00002000", arg_types=["struct_a *"])
        funcs_dir = tmp_path / "functions"
        call2 = {
            "seq": 0,
            "op": "CALL",
            "callee": "callee_func",
            "callee_addr": "00002000",
            "args": [{"vn": "ca0", "size": 8}],
            "arg_types": ["struct_a *"],
        }
        data2 = {
            "schema_version": 9,
            "function": "caller2",
            "entry": "00004000",
            "arch": "test",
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
        assert caller_param_type(f, "vbuf", ctx) == "struct_a"

    def test_returns_none_dest_not_param(self, tmp_path):
        """Dest varnode is not a parameter -> None."""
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
        """caller_ctx is None -> None."""
        f = mkfunc(entry="00002000", ops=[], varnodes=[PARAM_BUF])
        assert caller_param_type(f, "vbuf", None) is None
