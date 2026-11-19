"""Unit tests for the high-pcode data-flow engine.

These are pure-python: every ``Func`` is built in-memory with :func:`mkfunc`, so
the suite needs no binary, no Ghidra and no Docker. Integrated detection on real
compiled code is covered by the Docker e2e suite (``tests/e2e``, ``make e2e``);
here we pin the individual algorithms the e2e output cannot isolate.
"""

from sem_boundcheck.pcode.allocs import (
    allocation_fields,
    find_allocations,
    recover_capacity,
)
from sem_boundcheck.pcode.cfg import Dominators
from sem_boundcheck.pcode.dataflow import backward_slice
from sem_boundcheck.pcode.detector import detect, detect_in_func
from sem_boundcheck.pcode.model import Func
from sem_boundcheck.pcode.pointers import dest_fields, resolve_pointer
from sem_boundcheck.pcode.sinks import find_sinks

FIELD = ("param_1/a0:4", 0xE018)  # a struct field at param_1 + 0xe018


# --- builders ------------------------------------------------------------- #


def vn(v):
    return {"vn": v}


def const(c, size=4):
    return {"const": c, "size": size}


def op(seq, opc, out=None, ins=(), addr=None):
    d = {"seq": seq, "op": opc, "inputs": [dict(i) for i in ins]}
    if out is not None:
        d["output"] = {"vn": out}
    if addr is not None:
        d["addr"] = addr
    return d


def blk(bid, pred, succ, ops):
    return {"block": bid, "pred": pred, "succ": succ, "ops": ops}


def mkfunc(ops=(), blocks=(), calls=(), locals=(), varnodes=()):
    return Func.from_dict(
        {
            "schema_version": 7,
            "function": "t",
            "entry": "00001000",
            "ops": list(ops),
            "varnodes": list(varnodes),
            "blocks": list(blocks),
            "calls": list(calls),
            "locals": list(locals),
            "rodata": [],
        }
    )


def _calls(specs):
    """specs: list of (seq, callee, [args]) -> calls list."""
    return [{"seq": s, "callee": c, "args": a} for s, c, a in specs]


# A base param varnode so resolve_pointer yields a stable (highvar/storage) key.
A0 = {
    "vn": "a0",
    "highvar": "param_1",
    "storage": {"description": "a0:4", "kind": "register"},
}


# --- tests ---------------------------------------------------------------- #


class TestModel:
    def test_indexes_ops_and_defmap(self):
        f = mkfunc(
            ops=[op(0, "COPY", out="v1", ins=[const(5)]), op(1, "INT_ADD", out="v2")]
        )
        assert f.schema_version == 7
        assert f.ops[1]["seq"] == 1
        assert f.defmap["v1"] == 0
        assert f.def_op("v2")["op"] == "INT_ADD"
        assert f.def_op("nope") is None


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


class TestAllocSize:
    def test_known_allocator_reads_size_arg_not_flags(self):
        # __kmalloc(size, flags): a variable size yields no constant capacity; the
        # GFP-flags constant in arg1 must never be read as the size.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__kmalloc", [vn("v1"), const(0x20)])]),
        )
        assert find_allocations(f) == []
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__kmalloc", [const(0x100), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x100]

    def test_skb_allocator_reads_arg0_only(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__alloc_skb", [vn("v1"), const(0x20), const(0)])]),
        )
        assert find_allocations(f) == []

    def test_calloc_family_is_count_times_size(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "kcalloc", [const(0x10), const(0x20), const(0xCC0)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x200]

    def test_unknown_wrapper_uses_single_plausible_constant(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "RTMP_SomeAllocateThing", [const(0), const(0x800)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x800]

    def test_page_allocator_is_skipped(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__get_free_pages", [const(0x20), const(3)])]),
        )
        assert find_allocations(f) == []

    def test_devm_kmalloc_reads_size_arg1_not_device_or_flags(self):
        # devm_kmalloc(dev, size, flags): device is arg0, size arg1, GFP arg2.
        # Only arg1 (64) is the capacity; the flags const must not be read.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "devm_kmalloc", [vn("vdev"), const(64), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [64]

    def test_devm_kcalloc_is_count_times_size_at_shifted_args(self):
        # devm_kcalloc(dev, count, size): product of arg1*arg2.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls(
                [(0, "devm_kcalloc", [vn("vdev"), const(8), const(16), const(0x20)])]
            ),
        )
        assert [a["size"] for a in find_allocations(f)] == [128]

    def test_krealloc_reads_size_arg1(self):
        # krealloc(ptr, size, flags): ptr arg0, size arg1.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "krealloc", [vn("vptr"), const(256), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [256]

    def test_vmalloc_node_reads_arg0(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "vmalloc_node", [const(0x1000), vn("vnode")])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x1000]


class TestSinkSpecs:
    def test_strscpy_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "strscpy", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "strscpy"
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vdst"

    def test_strlcat_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "strlcat", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1 and sinks[0].length_vn == "vn"


class TestCapacity:
    def _sink(self, f):
        return find_sinks(f)[0]

    def test_direct_link_is_high(self):
        # p = malloc(64); memcpy(p, ...) — dest derives from the alloc return.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")
        assert "direct" in detail

    def test_field_match_is_high(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_ADD", out="vsaddr", ins=[vn("a0"), const(0xE018)]),
                op(2, "STORE", ins=[const(0), vn("vsaddr"), vn("vp")]),
                op(3, "INT_ADD", out="vladdr", ins=[vn("a0"), const(0xE018)]),
                op(4, "LOAD", out="vdest", ins=[const(0), vn("vladdr")]),
                op(5, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(0x800)]),
                    (5, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")]),
                ]
            ),
            varnodes=[A0],
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (0x800, "heap", "high")
        assert "@field" in detail

    def test_outparam_link_is_high(self):
        # void alloc_buf(&p, 64); INDIRECT at the call addr carries the buffer.
        f = mkfunc(
            ops=[
                op(0, "CALL", addr="2000"),  # no output: out-param allocator
                op(
                    1, "INDIRECT", out="vb", ins=[vn("vprev"), const(0x10)], addr="2000"
                ),
                op(2, "CALL", addr="2010"),
            ],
            calls=_calls(
                [
                    (0, "alloc_buf", [vn("voutp"), const(64)]),
                    (2, "memcpy", [vn("vb"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")
        assert "out-param" in detail

    def test_stack_not_applied_to_heap_return_dest(self):
        # dest is a kmalloc return (CALL@); the stack extent must NOT be used.
        f = mkfunc(
            ops=[
                op(
                    0, "CALL", out="vp", addr="3000"
                ),  # variable-size kmalloc -> no alloc
                op(1, "CALL", addr="3010"),
            ],
            calls=_calls(
                [
                    (0, "kmalloc", [vn("vsz"), const(0x20)]),
                    (1, "memset", [vn("vp"), const(0), vn("vn")]),
                ]
            ),
            locals=[{"size": 64}],
        )
        assert recover_capacity(f, self._sink(f)) == (None, None, None, None)

    def test_stack_applied_to_stack_dest(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="3010")],
            calls=_calls([(0, "memcpy", [vn("sp"), vn("vsrc"), vn("vn")])]),
            locals=[{"size": 128}],
            varnodes=[
                {
                    "vn": "sp",
                    "highvar": "buf",
                    "storage": {"description": "Stack[-0x80]", "kind": "stack"},
                }
            ],
        )
        cap, src, conf, _ = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (128, "stack", "low")


class TestGuardConst:
    def _detect(self, cmp_opc, cmp_const, cap, alloc):
        # p = alloc(cap); if (n <cmp> K) memcpy(p, src, n);
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, cmp_opc, out="vc", ins=[vn("vn"), const(cmp_const)], addr="1008"),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[blk(0, [], [1], [0, 1, 2]), blk(1, [0], [], [3])],
            calls=_calls(
                [
                    (0, alloc, [const(cap)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        return detect_in_func(f)

    def test_inclusive_guard_over_capacity_fires(self):
        cands = self._detect("INT_LESSEQUAL", 128, 64, "malloc")
        assert len(cands) == 1
        c = cands[0]
        assert c["alloc_size"] == 64
        assert c["guard_const"] == 128
        assert c["gap"] == 64
        assert c["cmp_op"] == "INT_LESSEQUAL"
        assert c["capacity_confidence"] == "high"

    def test_exclusive_boundary_does_not_fire(self):
        # n < 129 admits at most 128 == capacity: effective max is not an overflow.
        assert self._detect("INT_LESS", 129, 128, "malloc") == []

    def test_address_immediate_is_not_a_guard(self):
        # A COPY of a large code/data address must not be harvested as a bound.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "COPY", out="vimm", ins=[const(0xFD884)], addr="1004"),
                op(2, "INT_EQUAL", out="vc", ins=[vn("vn"), vn("vimm")], addr="1008"),
                op(3, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(4, "CALL", addr="1010"),
            ],
            blocks=[blk(0, [], [1], [0, 1, 2, 3]), blk(1, [0], [], [4])],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (4, "memcpy", [vn("vp"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        # INT_EQUAL is not a bound compare, and 0xfd884 entered via COPY anyway.
        assert detect_in_func(f) == []


class TestRobustness:
    def test_null_callee_does_not_crash(self):
        # Unresolved indirect calls carry callee == null in the real driver.
        f = mkfunc(calls=[{"seq": 0, "op": "CALLIND", "callee": None, "args": []}])
        assert find_sinks(f) == []
        assert detect_in_func(f) == []


def _func_dict(name, ops=(), blocks=(), calls=()):
    """Raw schema-v7 dict (what Func.load reads), for on-disk corpus tests."""
    return {
        "schema_version": 7,
        "function": name,
        "entry": "00001000",
        "ops": list(ops),
        "varnodes": [],
        "blocks": list(blocks),
        "calls": list(calls),
        "locals": [],
        "rodata": [],
    }


class TestParallelDetect:
    """detect(jobs=N) must return identical findings for any N."""

    def _firing(self, name, cap, guard):
        return _func_dict(
            name,
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(
                    1,
                    "INT_LESSEQUAL",
                    out="vc",
                    ins=[vn("vn"), const(guard)],
                    addr="1008",
                ),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[blk(0, [], [1], [0, 1, 2]), blk(1, [0], [], [3])],
            calls=_calls(
                [
                    (0, "malloc", [const(cap)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )

    def _write_corpus(self, tmp_path):
        import json

        for i, (cap, guard) in enumerate([(64, 128), (16, 64), (256, 1024)]):
            (tmp_path / f"{i:04x}_func_{i}.pcode.json").write_text(
                json.dumps(self._firing(f"func_{i}", cap, guard))
            )
        # An empty function (no sinks) so a worker returns nothing to merge.
        (tmp_path / "ffff_empty.pcode.json").write_text(json.dumps(_func_dict("empty")))

    def test_serial_and_parallel_identical(self, tmp_path):
        self._write_corpus(tmp_path)
        serial, nf_s, ns_s = detect(tmp_path, jobs=1)
        parallel, nf_p, ns_p = detect(tmp_path, jobs=2)
        assert serial == parallel
        assert (nf_s, ns_s) == (nf_p, ns_p)
        assert len(serial) == 3  # three firing functions
