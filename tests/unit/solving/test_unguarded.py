"""Unit tests for the UnguardedCopyChecker.

Each test builds a Func with a sink and known capacity, constructs a SinkContext,
and runs the checker directly. No Ghidra, Docker or binary needed.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.allocs import find_allocations
from binprobe.pcode.analysis.capacity import recover_capacity
from binprobe.pcode.analysis.checkers import SinkContext
from binprobe.pcode.analysis.dataflow import backward_slice
from binprobe.pcode.analysis.sinks import find_sinks
from binprobe.pcode.ir.cfg import Dominators
from binprobe.pcode.solving.solver import compare_ops
from binprobe.pcode.solving.unguarded import UnguardedCopyChecker

checker = UnguardedCopyChecker()


def _make_ctx(ops, blocks, calls, varnodes=()):
    """Build a SinkContext from raw pcode components."""
    f = mkfunc(ops=ops, blocks=blocks, calls=calls, varnodes=varnodes)
    sinks = find_sinks(f)
    assert sinks, "no sink found in fixture"
    sink = sinks[0]
    allocs = find_allocations(f)
    cap_result = recover_capacity(f, sink, allocs=allocs)
    capacity, cap_source, cap_conf, cap_detail = cap_result
    assert capacity is not None, "no capacity recovered"

    dom = Dominators(f)
    cmp_list = compare_ops(f)

    slice_cache = {}

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        cached = slice_cache.get(key)
        if cached is None:
            cached, _ = backward_slice(f, start)
            slice_cache[key] = cached
        return cached

    len_vns = sliced(sink.length_vn)
    sink_block = f.block_of_seq.get(sink.seq)

    branches = []
    for fop in f.ops:
        if fop.get("op") != "CBRANCH":
            continue
        cbr_block = f.block_of_seq.get(fop["seq"])
        if cbr_block is None:
            continue
        from binprobe.pcode.ir.model import input_vn as _iv

        inputs = fop.get("inputs", [])
        if len(inputs) < 2:
            continue
        cond_vn = _iv(inputs[1])
        if cond_vn is None:
            continue
        succ = f.blocks_by_id.get(cbr_block, {}).get("succ", [])
        if len(succ) != 2:
            continue
        branches.append((cbr_block, succ[0], succ[1], cond_vn))

    return SinkContext(
        func=f,
        sink=sink,
        capacity=capacity,
        cap_source=cap_source,
        cap_conf=cap_conf,
        cap_detail=cap_detail,
        len_vns=len_vns,
        sink_block=sink_block,
        width_bytes=sink.length_size or f.varnode_size(sink.length_vn) or 4,
        branches=branches,
        dom=dom,
        sliced=sliced,
        compare_list=cmp_list,
        alloc_line=0,
        length_multiplier=1,
    )


class TestUnguardedCopyChecker:
    def test_no_branches_at_all(self):
        # malloc(64) + memcpy, no CBRANCH anywhere → unguarded.
        ctx = _make_ctx(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            blocks=[blk(0, [], [], [0, 1])],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        results = checker.check(ctx)
        assert len(results) == 1
        c = results[0]
        assert c["guard_type"] == "none"
        assert c["guard_const"] is None
        assert c["z3_status"] == "not_applicable"
        assert c["alloc_size"] == 64

    def test_branch_guards_flag_not_length(self):
        # malloc(64) + if (flag) memcpy(..., n). The branch guards a flag,
        # not the length n. The length is unguarded.
        ctx = _make_ctx(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(
                    1,
                    "INT_NOTEQUAL",
                    out="vc",
                    ins=[vn("vflag"), const(0)],
                    addr="1004",
                ),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="1008"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),
                blk(2, [0], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        results = checker.check(ctx)
        assert len(results) == 1
        assert results[0]["guard_type"] == "none"

    def test_branch_guards_length_not_unguarded(self):
        # malloc(64) + if (n <= 64) memcpy → guard mentions n AND is a tight
        # upper bound. The solver (which runs first) would set the flag.
        ctx = _make_ctx(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(
                    1,
                    "INT_LESSEQUAL",
                    out="vc",
                    ins=[vn("vn"), const(64)],
                    addr="1008",
                ),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),
                blk(2, [0], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        ctx.solver_found_upper_bound = True
        results = checker.check(ctx)
        assert results == []

    def test_non_dominating_branch_ignored(self):
        # A branch exists but does NOT dominate the sink block → unguarded.
        ctx = _make_ctx(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
                # Branch in a separate block that doesn't dominate the sink.
                op(
                    2,
                    "INT_LESSEQUAL",
                    out="vc",
                    ins=[vn("vn"), const(64)],
                    addr="2000",
                ),
                op(3, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="2004"),
            ],
            blocks=[
                blk(0, [], [], [0, 1]),  # sink block, no preds from branch
                blk(1, [], [2, 3], [2, 3]),  # branch block, not dominating 0
                blk(2, [1], [], []),
                blk(3, [1], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        results = checker.check(ctx)
        assert len(results) == 1
        assert results[0]["guard_type"] == "none"
