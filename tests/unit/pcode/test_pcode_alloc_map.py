"""Unit tests for the alloc_map.json loader and its capacity tier.

``load_field_caps`` indexes ``--alloc-map`` output by struct-field offset;
``recover_capacity`` tier 2b consumes it cross-function. Pure-python: alloc
maps are written to tmp_path, Funcs are built in memory with the shared
builders.
"""

import json

from _pcode_builders import A0, const, func_dict, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.confidence import Confidence
from binprobe.pcode.analysis.alloc_map import (
    FieldCap,
    load_field_caps,
    pick_field_cap,
    resolve_variable_cap,
)
from binprobe.pcode.analysis.callers import caller_param_capacity, load_callgraph
from binprobe.pcode.analysis.capacity import recover_capacity
from binprobe.pcode.analysis.sinks import find_sinks

# The dnsmasq CVE-2017-14491 reply buffer shape: allocated in main() with a
# runtime-config size, stored into the daemon struct at offset 848. Previously
# dropped by the loader (size is None); must now be indexed as config-backed.
PACKET_ENTRY = {
    "function": "main",
    "function_addr": "001068c0",
    "callee": "safe_malloc",
    "size": None,
    "size_expr": "variable",
    "size_vn": "v188",
    "stores": [{"kind": "field", "field_offset": 848, "base_type": "ulong"}],
    "unwrapped_via": "safe_malloc -> calloc",
}


def _write_map(tmp_path, entries):
    (tmp_path / "alloc_map.json").write_text(json.dumps({"schema_version": 1, "entries": entries}))
    return tmp_path


class TestLoadFieldCaps:
    def test_missing_file_returns_none(self, tmp_path):
        assert load_field_caps(tmp_path) is None

    def test_concrete_entry_indexed(self, tmp_path):
        d = _write_map(
            tmp_path,
            [
                {
                    "function": "init",
                    "function_addr": "00001000",
                    "callee": "malloc",
                    "size": 88,
                    "size_vn": None,
                    "stores": [{"kind": "field", "field_offset": 76, "base_type": "int"}],
                }
            ],
        )
        by_off = load_field_caps(d)
        (cap,) = by_off[76]
        assert cap.size == 88
        assert cap.detail == "malloc(88) @init"

    def test_variable_entry_kept_as_config_backed(self, tmp_path):
        by_off = load_field_caps(_write_map(tmp_path, [PACKET_ENTRY]))
        (cap,) = by_off[848]
        assert cap.size is None
        assert cap.size_vn == "v188"
        assert cap.function == "main"
        assert cap.function_addr == "001068c0"
        assert cap.base_type == "ulong"
        assert "config-backed" in cap.detail
        assert "safe_malloc" in cap.detail

    def test_concrete_and_variable_same_offset(self, tmp_path):
        concrete = dict(PACKET_ENTRY, callee="malloc", size=4096, size_vn=None)
        by_off = load_field_caps(_write_map(tmp_path, [PACKET_ENTRY, concrete]))
        assert {c.size for c in by_off[848]} == {None, 4096}


class TestCrossFuncCapacity:
    def _field_dest_func(self):
        # Destination loaded from struct field +848; no in-function allocation.
        return mkfunc(
            ops=[
                op(0, "INT_ADD", out="vladdr", ins=[vn("a0"), const(848)]),
                op(1, "LOAD", out="vdest", ins=[const(0), vn("vladdr")]),
                op(2, "CALL", addr="1010"),
            ],
            calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn", 4)])]),
            varnodes=[A0],
        )

    def _sink(self, f):
        return find_sinks(f)[0]

    def test_concrete_cross_func_field_is_low(self):
        f = self._field_dest_func()
        caps = {848: [FieldCap(4096, "malloc(4096) @init", None, "init", "00001000", None)]}
        cap, src, conf, detail = recover_capacity(f, self._sink(f), global_field_caps=caps)
        assert (cap, src, conf) == (4096, "heap", "low")
        assert "cross-func @field+848" in detail

    def test_variable_only_match_recovers_no_capacity(self):
        # The link is proven (offset 848) but the size is runtime-variable:
        # no concrete number may be invented for it yet.
        f = self._field_dest_func()
        caps = {
            848: [
                FieldCap(
                    None,
                    "safe_malloc(var) @main [config-backed]",
                    "v188",
                    "main",
                    "001068c0",
                    "ulong",
                )
            ]
        }
        assert recover_capacity(f, self._sink(f), global_field_caps=caps) == (
            None,
            None,
            None,
            None,
        )

    def test_concrete_preferred_over_variable_at_same_offset(self):
        f = self._field_dest_func()
        caps = {
            848: [
                FieldCap(
                    None,
                    "safe_malloc(var) @main [config-backed]",
                    "v188",
                    "main",
                    "001068c0",
                    "ulong",
                ),
                FieldCap(512, "malloc(512) @init", None, "init", "00001000", None),
            ]
        }
        cap, _, _, _ = recover_capacity(f, self._sink(f), global_field_caps=caps)
        assert cap == 512


def _write_pcode(tmp_path, addr, name, **kw):
    import json as _json

    d = tmp_path / "functions"
    d.mkdir(exist_ok=True)
    path = d / f"{addr}_{name}.pcode.json"
    path.write_text(_json.dumps(func_dict(name, entry=addr, **kw)))
    return path


def _write_alloc_map(tmp_path, entries):
    import json as _json

    (tmp_path / "alloc_map.json").write_text(_json.dumps({"entries": entries}))


def _write_callgraph(tmp_path, by_callee):
    import json as _json

    (tmp_path / "callgraph.json").write_text(
        _json.dumps(
            {
                addr: {"address": addr, "called_by": [{"address": c} for c in callers]}
                for addr, callers in by_callee.items()
            }
        )
    )


# phi(config_read, 512) + 1035 -> floor 512 + 1035 (the dnsmasq packet shape)
SIZE_FLOOR_OPS = [
    op(0, "LOAD", out="vconf", ins=[const(0), vn("a0")]),
    op(1, "INT_ZEXT", out="vc", ins=[vn("vconf")]),
    op(2, "COPY", out="vdef", ins=[const(512)]),
    op(3, "MULTIEQUAL", out="vphi", ins=[vn("vc"), vn("vdef")]),
    op(4, "INT_ADD", out="vsize", ins=[vn("vphi"), const(1035)]),
]

VAR_CAP = FieldCap(
    None, "safe_malloc(var) @main [config-backed]", "vsize", "main", "00001000", "ulong"
)


class TestPickFieldCap:
    def test_single_concrete(self):
        pick = pick_field_cap([FieldCap(64, "malloc(64) @init", None, "init", "a", "struct_a")])
        assert pick is not None and pick.size == 64

    def test_same_base_type_smallest(self):
        caps = [
            FieldCap(64, "m(64)", None, "f1", "a", "struct_a"),
            FieldCap(128, "m(128)", None, "f2", "a", "struct_a"),
        ]
        assert pick_field_cap(caps).size == 64

    def test_colliding_base_types_disagreeing_sizes_untrusted(self):
        # Same offset stored by two DIFFERENT structs with different sizes:
        # neither may be trusted for an arbitrary destination.
        caps = [
            FieldCap(64, "m(64)", None, "f1", "a", "struct_a"),
            FieldCap(1024, "m(1024)", None, "f2", "b", "struct_b"),
        ]
        assert pick_field_cap(caps) is None

    def test_colliding_base_types_agreeing_sizes_kept(self):
        caps = [
            FieldCap(64, "m(64)", None, "f1", "a", "struct_a"),
            FieldCap(64, "m(64)", None, "f2", "b", "struct_b"),
        ]
        assert pick_field_cap(caps).size == 64

    def test_variable_only_yields_no_concrete_pick(self):
        assert pick_field_cap([VAR_CAP]) is None


class TestResolveVariableCap:
    def test_config_phi_plus_constant_folds_to_floor(self, tmp_path):
        _write_pcode(tmp_path, "00001000", "main", ops=SIZE_FLOOR_OPS)
        assert resolve_variable_cap(tmp_path, VAR_CAP) == 1547

    def test_pure_variable_size_yields_none(self, tmp_path):
        ops = [op(0, "LOAD", out="vsize", ins=[const(0), vn("a0")])]
        _write_pcode(tmp_path, "00001000", "main", ops=ops)
        assert resolve_variable_cap(tmp_path, VAR_CAP) is None

    def test_missing_allocating_function_yields_none(self, tmp_path):
        assert resolve_variable_cap(tmp_path, VAR_CAP) is None

    def test_concrete_cap_not_resolved(self, tmp_path):
        cap = FieldCap(64, "malloc(64) @init", "v1", "init", "00001000", None)
        assert resolve_variable_cap(tmp_path, cap) is None


BUF_PARAM = {
    "vn": "vbuf",
    "highvar": "param_1",
    "storage": {"kind": "register", "register": "RDI", "description": "RDI:8"},
}


class TestCallerParamWalk:
    def _writer(self):
        # memcpy(param_1, src, len) — dest is the buffer parameter
        return mkfunc(
            ops=[op(0, "CALL", addr="1010")],
            calls=_calls([(0, "memcpy", [vn("vbuf"), vn("vsrc"), vn("vn", 4)])]),
            varnodes=[BUF_PARAM],
            entry="00002000",
        )

    def _mid(self, tmp_path, addr, arg_vn, ops, calls, varnodes=(), locals_=()):
        return _write_pcode(
            tmp_path, addr, "mid", ops=ops, calls=calls, varnodes=varnodes, locals=locals_
        )

    def test_field_cap_via_caller_walk(self, tmp_path):
        # mid passes daemon->packet (field 848) as the buffer param; the only
        # allocation of that field is variable-size in main -> size floor.
        writer = self._writer()
        _write_pcode(
            tmp_path,
            "00003000",
            "mid",
            ops=[
                op(0, "PTRADD", out="vf", ins=[vn("a1"), const(106), const(8)]),
                op(1, "LOAD", out="varg", ins=[const(0), vn("vf")]),
                op(2, "CALL", addr="1020"),
            ],
            calls=[{"seq": 2, "callee": "memcpy", "args": [], "callee_addr": "00002000"}],
            varnodes=[BUF_PARAM]
            + [
                {"vn": "varg", "highvar": "hdr", "storage": {"kind": "register"}},
                {
                    "vn": "a1",
                    "highvar": "param_2",
                    "storage": {"kind": "register", "description": "RSI:8"},
                },
            ],
        )
        # fix the call args to pass varg as arg0 of the writer
        import json as _json

        pf = tmp_path / "functions" / "00003000_mid.pcode.json"
        d = _json.loads(pf.read_text())
        d["calls"][0]["args"] = [{"vn": "varg", "size": 8, "space": "register"}]
        pf.write_text(_json.dumps(d))

        _write_callgraph(tmp_path, {"00002000": ["00003000"]})
        _write_alloc_map(
            tmp_path,
            [
                {
                    "function": "main",
                    "function_addr": "00001000",
                    "callee": "safe_malloc",
                    "size": None,
                    "size_vn": "vsize",
                    "stores": [{"kind": "field", "field_offset": 848, "base_type": "ulong"}],
                }
            ],
        )
        _write_pcode(tmp_path, "00001000", "main", ops=SIZE_FLOOR_OPS)

        caps = load_field_caps(tmp_path)
        ctx = {"callgraph": load_callgraph(tmp_path), "decomp_dir": str(tmp_path)}
        cap, src, conf, detail = caller_param_capacity(writer, "vbuf", ctx, caps)
        assert (cap, src, conf) == (1547, "heap", Confidence.medium)
        assert "field+848" in detail and "floor" in detail

    def test_stack_local_via_caller_walk(self, tmp_path):
        writer = self._writer()
        _write_pcode(
            tmp_path,
            "00003000",
            "mid",
            ops=[
                op(0, "INT_ADD", out="varg", ins=[vn("sp"), const(-64)]),
                op(1, "CALL", addr="1020"),
            ],
            calls=[
                {
                    "seq": 1,
                    "callee": "memcpy",
                    "args": [{"vn": "varg", "size": 8, "space": "stack"}],
                    "callee_addr": "00002000",
                }
            ],
            varnodes=[
                BUF_PARAM,
                {
                    "vn": "varg",
                    "highvar": "buf",
                    "storage": {"kind": "stack", "description": "Stack[-0x40]"},
                },
                {"vn": "sp", "highvar": "SP", "storage": {"kind": "stack", "description": "SP:8"}},
            ],
            locals_=[
                {"name": "buf", "size": 64, "storage": {"kind": "stack", "stack_offset": -64}}
            ],
        )
        _write_callgraph(tmp_path, {"00002000": ["00003000"]})
        ctx = {"callgraph": load_callgraph(tmp_path), "decomp_dir": str(tmp_path)}
        cap, src, conf, detail = caller_param_capacity(writer, "vbuf", ctx, None)
        assert (cap, src, conf) == (64, "stack", Confidence.medium)

    def test_depth_bound_stops(self, tmp_path):
        # A param chain that never bottoms out: bounded depth, no hang, no cap.
        writer = self._writer()
        _write_pcode(
            tmp_path,
            "00003000",
            "mid",
            ops=[op(0, "CALL", addr="1020")],
            calls=[
                {
                    "seq": 0,
                    "callee": "memcpy",
                    "args": [{"vn": "vbuf2", "size": 8, "space": "register"}],
                    "callee_addr": "00002000",
                }
            ],
            varnodes=[
                BUF_PARAM,
                {
                    "vn": "vbuf2",
                    "highvar": "param_1",
                    "storage": {"kind": "register", "description": "RDI:8"},
                },
            ],
        )
        # mid is its own caller: a cycle
        _write_callgraph(tmp_path, {"00002000": ["00003000"], "00003000": ["00003000"]})
        ctx = {"callgraph": load_callgraph(tmp_path), "decomp_dir": str(tmp_path)}
        assert caller_param_capacity(writer, "vbuf", ctx, None) is None
