"""Unit tests for the pcode primitives: model, dataflow, dominators, pointers.

Pure-python: every ``Func`` is built in memory with the shared builders, so the
suite needs no binary, Ghidra or Docker. Integrated detection on real compiled
code is covered by the Docker e2e suite (``tests/e2e``, ``make e2e``).
"""

import json

import pytest
from _pcode_builders import A0, FIELD, blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.capacity import allocation_fields
from binprobe.pcode.analysis.dataflow import backward_slice, shared_varnodes
from binprobe.pcode.analysis.pointers import dest_fields, resolve_pointer
from binprobe.pcode.ir.cfg import Dominators, _entry_block, compute_dominators
from binprobe.pcode.ir.model import Func


class TestModel:
    def test_indexes_ops_and_defmap(self):
        f = mkfunc(ops=[op(0, "COPY", out="v1", ins=[const(5)]), op(1, "INT_ADD", out="v2")])
        assert f.schema_version == 7
        assert f.ops[1]["seq"] == 1
        assert f.defmap["v1"] == 0
        assert f.def_op("v2")["op"] == "INT_ADD"
        assert f.def_op("nope") is None

    def test_rejects_unsupported_schema_version(self):
        with pytest.raises(ValueError, match="schema_version"):
            Func.from_dict({"schema_version": 99, "ops": []})

    def test_rejects_missing_ops_key(self):
        with pytest.raises(ValueError, match="ops"):
            Func.from_dict({"schema_version": 7})

    def test_rejects_misnumbered_seq(self):
        with pytest.raises(ValueError, match="seq"):
            Func.from_dict({"schema_version": 7, "ops": [{"seq": 5, "op": "COPY"}]})

    def test_empty_ops_is_allowed(self):
        # A real but trivial function (no ops) is valid — only a MISSING key is
        # a malformed file.
        f = Func.from_dict({"schema_version": 7, "ops": []})
        assert f.ops == []

    def test_schema_v9_accepted(self):
        f = Func.from_dict({"schema_version": 9, "ops": []})
        assert f.schema_version == 9


class TestDataflow:
    def test_backward_slice_follows_defuse_and_collects_consts(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="s", ins=[vn("a"), const(0x10)]),
                op(1, "INT_MULT", out="a", ins=[vn("b"), const(4)]),
            ]
        )
        vns, consts = backward_slice(f, "s")
        assert {"s", "a", "b"} <= vns
        assert {0x10, 4} <= consts

    def test_opaque_stops_descent(self):
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="x", ins=[const(0), vn("ptr")]),
            ]
        )
        vns, _ = backward_slice(f, "x", opaque={"LOAD"})
        assert "x" in vns and "ptr" not in vns

    def test_slice_too_large_raises_not_truncates(self):
        from binprobe.pcode.analysis.dataflow import SliceTooLarge

        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="a", ins=[vn("b"), vn("c")]),
                op(1, "INT_ADD", out="b", ins=[vn("d"), vn("e")]),
            ]
        )
        # A silently truncated slice can drop the guard<->length link; the cap
        # must fail loudly instead.
        with pytest.raises(SliceTooLarge):
            backward_slice(f, "a", max_ops=1)


class TestDominators:
    def test_entry_dominates_all_and_branch(self):
        f = mkfunc(
            blocks=[
                blk(0, [], [1, 2], []),
                blk(1, [0], [3], []),
                blk(2, [0], [3], []),
                blk(3, [1, 2], [], []),
            ]
        )
        dom = Dominators(f)
        assert dom.dominates(0, 3)
        assert dom.dominates(0, 1)
        assert not dom.dominates(1, 3)  # 3 reachable via 2 as well
        assert not dom.dominates(3, 0)

    def test_entry_block_chosen_by_func_entry_not_list_order(self):
        # A no-pred stub is listed before the real entry; the dominator root must
        # be the block whose start == func.entry ("00001000"), not the first
        # predecessor-less block in list order.
        from binprobe.pcode.ir.cfg import _entry_block

        f = mkfunc(
            blocks=[
                blk(9, [], [], [], start="00009000"),  # no-pred stub, listed first
                blk(0, [], [1], [], start="00001000"),  # real entry
                blk(1, [0], [], []),
            ]
        )
        assert _entry_block(f) == 0


class TestPointers:
    def test_resolve_folds_constant_offset(self):
        f = mkfunc(
            ops=[op(0, "INT_ADD", out="vf", ins=[vn("a0"), const(0xE018)])],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vf") == FIELD

    def test_allocation_fields_maps_stored_alloc_to_field(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_ADD", out="vaddr", ins=[vn("a0"), const(0xE018)]),
                op(2, "STORE", ins=[const(0), vn("vaddr"), vn("vp")]),
            ],
            calls=_calls([(0, "malloc", [const(64)])]),
            varnodes=[A0],
        )
        assert allocation_fields(f).get(FIELD) == 64

    def test_dest_fields_includes_loaded_field(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vaddr", ins=[vn("a0"), const(0xE018)]),
                op(1, "LOAD", out="vdest", ins=[const(0), vn("vaddr")]),
            ],
            varnodes=[A0],
        )
        assert FIELD in dest_fields(f, "vdest")

    def test_resolve_scales_ptradd_by_step(self):
        # PTRADD(base, 106, 8) addresses base + 848 bytes. Folding the raw
        # index (106) would never match the exporter's byte field offsets.
        f = mkfunc(
            ops=[op(0, "PTRADD", out="vf", ins=[vn("a0"), const(106), const(8)])],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vf") == ("param_1/a0:4", 848)

    def test_resolve_ptradd_without_step_unchanged(self):
        f = mkfunc(
            ops=[op(0, "PTRADD", out="vf", ins=[vn("a0"), const(19)])],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vf") == ("param_1/a0:4", 19)

    def test_resolve_crosses_indirect(self):
        # INDIRECT models the same varnode re-materialized across a call; the
        # second input is the affecting op seq, not data.
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vf", ins=[vn("a0"), const(0xE018)]),
                op(1, "INDIRECT", out="vchurn", ins=[vn("vf"), const(1)]),
            ],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vchurn") == FIELD

    def test_none_input_returns_none(self):
        f = mkfunc()
        assert resolve_pointer(f, None) == (None, 0)

    def test_depth_cap_returns_none(self):
        ops = [op(i, "COPY", out=f"v{i}", ins=[vn(f"v{i - 1}")]) for i in range(66)]
        f = mkfunc(ops=ops)
        assert resolve_pointer(f, "v65") == (None, 0)

    def test_int_sub_negates_displacement(self):
        f = mkfunc(
            ops=[op(0, "INT_SUB", out="vf", ins=[vn("a0"), const(0x10)])],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vf") == ("param_1/a0:4", -16)

    def test_ptrsub_positive_displacement(self):
        f = mkfunc(
            ops=[op(0, "PTRSUB", out="vf", ins=[vn("a0"), const(0x20)])],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vf") == ("param_1/a0:4", 32)

    def test_swapped_operands_const_first(self):
        f = mkfunc(
            ops=[op(0, "INT_ADD", out="vf", ins=[const(0x10), vn("a0")])],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vf") == ("param_1/a0:4", 0x10)

    def test_variable_index_follows_base(self):
        f = mkfunc(
            ops=[op(0, "INT_ADD", out="vf", ins=[vn("a0"), vn("idx")])],
            varnodes=[A0],
        )
        base, off = resolve_pointer(f, "vf")
        assert base == "param_1/a0:4"
        assert off == 0

    def test_load_returns_opaque_marker(self):
        f = mkfunc(
            ops=[op(0, "LOAD", out="vf", ins=[const(0), vn("ptr")], addr="5000")],
        )
        assert resolve_pointer(f, "vf") == ("LOAD@5000", 0)

    def test_call_returns_opaque_marker(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="vf", addr="6000")],
        )
        assert resolve_pointer(f, "vf") == ("CALL@6000", 0)

    def test_load_followthrough_nested_struct(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vaddr", ins=[vn("a0"), const(0x10)]),
                op(1, "LOAD", out="vinner", ins=[const(0), vn("vaddr")], addr="5000"),
                op(2, "INT_ADD", out="vbuf", ins=[vn("vinner"), const(0x20)]),
            ],
            varnodes=[A0],
        )
        base, off = resolve_pointer(f, "vbuf")
        assert base == "param_1/a0:4[0x10]"
        assert off == 0x20

    def test_load_followthrough_no_post_offset(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vaddr", ins=[vn("a0"), const(0x10)]),
                op(1, "LOAD", out="vf", ins=[const(0), vn("vaddr")], addr="5000"),
            ],
            varnodes=[A0],
        )
        base, off = resolve_pointer(f, "vf")
        assert base == "param_1/a0:4[0x10]"
        assert off == 0

    def test_double_load_stops_at_second(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v0", ins=[vn("a0"), const(0x8)]),
                op(1, "LOAD", out="v1", ins=[const(0), vn("v0")], addr="4000"),
                op(2, "INT_ADD", out="v2", ins=[vn("v1"), const(0x10)]),
                op(3, "LOAD", out="v3", ins=[const(0), vn("v2")], addr="5000"),
                op(4, "INT_ADD", out="v4", ins=[vn("v3"), const(0x20)]),
            ],
            varnodes=[A0],
        )
        base, off = resolve_pointer(f, "v4")
        assert base == "LOAD@4000[0x10]"
        assert off == 0x20

    def test_load_followthrough_call_return(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vret", addr="6000"),
                op(1, "INT_ADD", out="vaddr", ins=[vn("vret"), const(0x10)]),
                op(2, "LOAD", out="vf", ins=[const(0), vn("vaddr")], addr="7000"),
                op(3, "INT_ADD", out="vbuf", ins=[vn("vf"), const(0x30)]),
            ],
            varnodes=[A0],
        )
        base, off = resolve_pointer(f, "vbuf")
        assert base == "CALL@6000[0x10]"
        assert off == 0x30

    def test_load_followthrough_zero_pre_offset(self):
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vinner", ins=[const(0), vn("a0")], addr="5000"),
                op(1, "INT_ADD", out="vbuf", ins=[vn("vinner"), const(0x20)]),
            ],
            varnodes=[A0],
        )
        base, off = resolve_pointer(f, "vbuf")
        assert base == "param_1/a0:4[0x0]"
        assert off == 0x20


class TestBackwardSlicePhi:
    def test_multiequal_follows_all_inputs(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="a", ins=[vn("x"), const(1)]),
                op(1, "INT_ADD", out="b", ins=[vn("y"), const(2)]),
                op(2, "MULTIEQUAL", out="phi", ins=[vn("a"), vn("b")]),
            ]
        )
        vns, consts = backward_slice(f, "phi")
        assert {"phi", "a", "b", "x", "y"} <= vns
        assert {1, 2} <= consts

    def test_multiequal_cycle_terminates(self):
        f = mkfunc(
            ops=[
                op(0, "MULTIEQUAL", out="a", ins=[vn("b"), vn("c")]),
                op(1, "COPY", out="b", ins=[vn("a")]),
            ]
        )
        vns, _ = backward_slice(f, "a")
        assert {"a", "b"} <= vns

    def test_list_start_vns(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="s1", ins=[vn("x"), const(1)]),
                op(1, "INT_ADD", out="s2", ins=[vn("y"), const(2)]),
            ]
        )
        vns, consts = backward_slice(f, ["s1", "s2"])
        assert {"s1", "s2", "x", "y"} <= vns
        assert {1, 2} <= consts


class TestSharedVarnodes:
    def test_intersection(self):
        assert shared_varnodes({"a", "b", "c"}, {"b", "c", "d"}) == {"b", "c"}

    def test_disjoint(self):
        assert shared_varnodes({"a"}, {"b"}) == set()


class TestFuncLoadFailures:
    def test_corrupt_json_raises(self, tmp_path):
        p = tmp_path / "bad.pcode.json"
        p.write_text("{not valid json")
        with pytest.raises(json.JSONDecodeError):
            Func.load(p)

    def test_nonexistent_raises_oserror(self):
        with pytest.raises(FileNotFoundError):
            Func.load("/no/such/file.pcode.json")


class TestFuncFromDictEdgeCases:
    def test_empty_blocks_produces_empty_cfg(self):
        f = Func.from_dict({"schema_version": 7, "ops": [], "blocks": []})
        assert f.blocks == []
        assert f.blocks_by_id == {}

    def test_malformed_varnodes_raises_key_error(self):
        with pytest.raises(KeyError):
            Func.from_dict({"schema_version": 7, "ops": [], "varnodes": [{"size": 4}]})

    def test_malformed_blocks_raises_key_error(self):
        with pytest.raises(KeyError):
            Func.from_dict({"schema_version": 7, "ops": [], "blocks": [{"pred": [], "succ": []}]})


class TestEntryBlockFallbacks:
    def test_no_pred_fallback(self):
        f = mkfunc(
            entry="",
            blocks=[
                blk(5, [3], [], []),
                blk(3, [], [], []),
            ],
        )
        assert _entry_block(f) == 3

    def test_lowest_id_fallback(self):
        f = mkfunc(
            entry="",
            blocks=[
                blk(5, [3], [], []),
                blk(3, [5], [], []),
            ],
        )
        assert _entry_block(f) == 3

    def test_empty_blocks_returns_none(self):
        f = mkfunc(blocks=[])
        assert _entry_block(f) is None


class TestComputeDominatorsEmpty:
    def test_empty_cfg_returns_empty_dict(self):
        f = mkfunc(blocks=[])
        assert compute_dominators(f) == {}
