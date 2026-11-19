"""Unit tests for the high-pcode data-flow engine.

These are pure-python: every ``Func`` is built in-memory with :func:`mkfunc`, so
the suite needs no binary, no Ghidra and no Docker. Integrated detection on real
compiled code is covered by the Docker e2e suite (``tests/e2e``, ``make e2e``);
here we pin the individual algorithms the e2e output cannot isolate.
"""

import pytest

from sem_boundcheck.pcode.allocs import find_allocations
from sem_boundcheck.pcode.capacity import allocation_fields, recover_capacity
from sem_boundcheck.pcode.cfg import Dominators
from sem_boundcheck.pcode.dataflow import backward_slice
from sem_boundcheck.pcode.detector import detect, detect_in_func
from sem_boundcheck.pcode.model import Func
from sem_boundcheck.pcode.pointers import dest_fields, resolve_pointer
from sem_boundcheck.pcode.sinks import find_sinks

FIELD = ("param_1/a0:4", 0xE018)  # a struct field at param_1 + 0xe018


# --- builders ------------------------------------------------------------- #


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

    def test_rejects_unsupported_schema_version(self):
        with pytest.raises(ValueError, match="schema_version"):
            Func.from_dict({"schema_version": 8, "ops": []})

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
        from sem_boundcheck.pcode.dataflow import SliceTooLarge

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
        from sem_boundcheck.pcode.cfg import _entry_block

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

    def test_unknown_wrapper_lone_const_recorded_with_variable_arg(self):
        # acme_alloc(ptr /*var*/, 2048): the lone plausible constant is taken as
        # the size even though a variable argument (often a context pointer) is
        # present. Whether that constant is trustworthy is decided later, in
        # recover_capacity (see TestCapacity), not here.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "acme_alloc", [vn("vptr"), const(0x800)])]),
        )
        allocs = find_allocations(f)
        assert [a["size"] for a in allocs] == [0x800]
        assert allocs[0]["unknown"] is True
        assert allocs[0]["var_arg_vns"] == ["vptr"]

    def test_unknown_wrapper_two_plausible_constants_is_refused(self):
        # Two plausible constants, no argument order known: ambiguous -> refuse.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "acme_alloc", [const(0x800), const(0x1000)])]),
        )
        assert find_allocations(f) == []

    def test_outparam_wrapper_keeps_lone_const_size(self):
        # alloc_buf(&p, 64): void return, the pointer arg is variable and the
        # lone constant is the size — recovered despite the variable argument.
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],  # no output: out-param allocator
            calls=_calls([(0, "alloc_buf", [vn("voutp"), const(64)])]),
        )
        allocs = find_allocations(f)
        assert [a["size"] for a in allocs] == [64]
        assert allocs[0]["has_output"] is False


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

    def test_copy_to_user_dest_is_kernel_source_arg1(self):
        # copy_to_user(user, kernel, n): dest buffer is the kernel source (arg1),
        # not the user pointer (arg0).
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "copy_to_user", [vn("vuser"), vn("vkern"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].dest_vn == "vkern"
        assert sinks[0].length_vn == "vn"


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

    def test_unknown_wrapper_const_rejected_when_length_is_alloc_var(self):
        # p = acme_alloc(n, 0x20); memcpy(p, src, n): the copied length n is the
        # wrapper's variable argument, so the constant 0x20 is a flag, not the
        # capacity (the real buffer is n bytes). No capacity may be recovered.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "acme_alloc", [vn("vn"), const(0x20)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        assert recover_capacity(f, self._sink(f)) == (None, None, None, None)

    def test_unknown_wrapper_const_kept_when_length_is_unrelated(self):
        # p = acme_alloc(ctx, 64); memcpy(p, src, n): the variable arg is an
        # unrelated context pointer, so the constant 64 IS the capacity.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "acme_alloc", [vn("vctx"), const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cap, src, conf, _ = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")

    def test_field_links_disagree_takes_largest_at_low_confidence(self):
        # Two allocations stored into two different fields (sizes 64 and 128), and
        # the destination is loaded from both fields: the link is ambiguous, so
        # take the largest and drop to low confidence.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp1", addr="1000"),  # malloc(64)
                op(1, "INT_ADD", out="fa1", ins=[vn("a0"), const(0x10)]),
                op(2, "STORE", ins=[const(0), vn("fa1"), vn("vp1")]),
                op(3, "CALL", out="vp2", addr="1010"),  # malloc(128)
                op(4, "INT_ADD", out="fa2", ins=[vn("a0"), const(0x20)]),
                op(5, "STORE", ins=[const(0), vn("fa2"), vn("vp2")]),
                op(6, "LOAD", out="ld1", ins=[const(0), vn("fa1")]),
                op(7, "LOAD", out="ld2", ins=[const(0), vn("fa2")]),
                op(8, "INT_ADD", out="vdest", ins=[vn("ld1"), vn("ld2")]),
                op(9, "CALL", addr="1020"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "malloc", [const(128)]),
                    (9, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
            varnodes=[A0],
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (128, "heap", "low")
        assert "@field" in detail

    def test_stack_not_applied_to_param_dest_with_scratch_local(self):
        # void f(char *buf){ char tmp[64]; memcpy(buf, ...); } — buf is a caller
        # buffer (param), tmp is unrelated. The scratch local's size must NOT be
        # borrowed as buf's capacity.
        f = mkfunc(
            ops=[op(0, "CALL", addr="3010")],
            calls=_calls([(0, "memcpy", [vn("vbuf"), vn("vsrc"), vn("vn")])]),
            locals=[{"size": 64}],
            varnodes=[
                {
                    "vn": "vbuf",
                    "highvar": "param_1",
                    "storage": {"description": "a0:4", "kind": "register"},
                }
            ],
        )
        assert recover_capacity(f, self._sink(f)) == (None, None, None, None)

    def test_outparam_with_status_return_is_linked(self):
        # posix_memalign(&p, 16, 64) returns an int status (has output) yet
        # delivers its buffer through the pointer arg; the INDIRECT at the call
        # addr must still link it (T3-A: gate on INDIRECT, not void return).
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vstatus", addr="2000"),  # returns status
                op(
                    1, "INDIRECT", out="vb", ins=[vn("vprev"), const(0x10)], addr="2000"
                ),
                op(2, "CALL", addr="2010"),
            ],
            calls=_calls(
                [
                    (0, "posix_memalign", [vn("voutp"), const(16), const(64)]),
                    (2, "memcpy", [vn("vb"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")
        assert "out-param" in detail

    def test_direct_links_disagree_takes_largest_at_low_confidence(self):
        # Two allocations both reach the destination (via a phi) with different
        # sizes: take the largest (least likely to invent an overflow) and drop
        # to low confidence rather than arbitrarily picking one.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp1", addr="1000"),
                op(1, "CALL", out="vp2", addr="1010"),
                op(2, "MULTIEQUAL", out="vdest", ins=[vn("vp1"), vn("vp2")]),
                op(3, "CALL", addr="1020"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "malloc", [const(128)]),
                    (3, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cap, src, conf, _ = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (128, "heap", "low")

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
            # succ = [false_edge, true_edge]; the sink runs on the true edge.
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),  # true edge: memcpy
                blk(2, [0], [], []),  # false edge: merge
            ],
            calls=_calls(
                [
                    (0, alloc, [const(cap)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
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
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2, 3]),
                blk(1, [0], [], [4]),  # true edge
                blk(2, [0], [], []),  # false edge
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (4, "memcpy", [vn("vp"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        # INT_EQUAL is not a bound compare, and 0xfd884 entered via COPY anyway.
        assert detect_in_func(f) == []


class TestGuardPolarity:
    def test_lower_bound_guard_does_not_fire(self):
        # if (n >= 16) memcpy(p, src, n)  with capacity 8.  A minimum check is
        # not an upper bound on the length, so no overflow may be reported.
        # n >= 16  ==  16 <= n  == INT_LESSEQUAL(16, n): length is operand 1.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(
                    1, "INT_LESSEQUAL", out="vc", ins=[const(16), vn("vn")], addr="1008"
                ),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            # sink on the true edge (succ[1]); the guard is a lower bound.
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),  # true edge: memcpy
                blk(2, [0], [], []),  # false edge: merge
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(8)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        assert detect_in_func(f) == []

    def test_guard_on_false_branch_fires_with_correct_max(self):
        # if (n > 64) return; memcpy(p, src, n)  with capacity 16.  The sink runs
        # on the FALSE edge, where n <= 64 — an upper bound.  n > 64 == 64 < n ==
        # INT_LESS(64, n): length is operand 1, sink on cmp-false.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESS", out="vc", ins=[const(64), vn("vn")], addr="1008"),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "COPY", out="vr", ins=[const(0)], addr="1010"),  # return path
                op(4, "CALL", addr="1020"),  # sink
            ],
            # succ = [false_edge, true_edge]: sink (n <= 64) on false, return on true.
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),  # true edge (n > 64): return
                blk(2, [0], [], [4]),  # false edge (n <= 64): sink
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(16)]),
                    (4, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cands = detect_in_func(f)
        assert len(cands) == 1
        c = cands[0]
        assert c["guard_const"] == 64
        assert c["gap"] == 48  # 64 admitted - 16 capacity
        assert c["cmp_op"] == "INT_LESS"
        assert c["inclusive"] is True  # NOT(64 < n) == n <= 64

    def test_addend_on_length_side_is_not_harvested_as_bound(self):
        # if (n + 0x100 <= cap_field) memcpy(p, src, n): the 0x100 is an addend on
        # the LENGTH side, and the bound side is an opaque LOAD with no constant.
        # No bound can be read, so nothing fires (the addend is never the bound).
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_ADD", out="vsum", ins=[vn("vn"), const(0x100)], addr="1004"),
                op(2, "LOAD", out="vcap", ins=[const(0), vn("vcapptr")], addr="1008"),
                op(
                    3,
                    "INT_LESSEQUAL",
                    out="vc",
                    ins=[vn("vsum"), vn("vcap")],
                    addr="100a",
                ),
                op(4, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(5, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2, 3, 4]),
                blk(1, [0], [], [5]),  # true edge: memcpy
                blk(2, [0], [], []),  # false edge: merge
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (5, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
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
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),  # true edge: memcpy
                blk(2, [0], [], []),  # false edge: merge
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(cap)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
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
        serial, nf_s, ns_s, fail_s = detect(tmp_path, jobs=1)
        parallel, nf_p, ns_p, fail_p = detect(tmp_path, jobs=2)
        assert serial == parallel
        assert (nf_s, ns_s, fail_s) == (nf_p, ns_p, fail_p)
        assert fail_s == []
        assert len(serial) == 3  # three firing functions

    def test_malformed_file_reported_not_swallowed(self, tmp_path):
        import json

        (tmp_path / "0001_good.pcode.json").write_text(
            json.dumps(self._firing("good", 64, 128))
        )
        # A file the loader rejects (future schema) must be surfaced, not treated
        # as a clean "no findings".
        (tmp_path / "0002_bad.pcode.json").write_text(
            json.dumps({"schema_version": 8, "ops": []})
        )
        cands, n_funcs, _n_sinks, failures = detect(tmp_path, jobs=1)
        assert len(cands) == 1  # the good function is still analysed
        assert n_funcs == 1
        assert len(failures) == 1
        assert "0002_bad.pcode.json" in failures[0]
