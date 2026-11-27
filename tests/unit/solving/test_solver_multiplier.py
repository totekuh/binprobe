"""Unit tests for SolverGuardChecker with length_multiplier > 1 (product sinks).

Product sinks like fread(buf, size, count, fp) copy size*count bytes. The guard
constrains count, so the solver divides capacity by size before Z3 and scales
the witness back afterwards. These tests exercise that path.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.allocs import find_allocations
from binprobe.pcode.analysis.capacity import recover_capacity
from binprobe.pcode.analysis.dataflow import backward_slice
from binprobe.pcode.analysis.sinks import find_sinks
from binprobe.pcode.checkers import CheckContext
from binprobe.pcode.checkers.guard_capacity_mismatch import GuardCapacityMismatchChecker
from binprobe.pcode.ir.cfg import Dominators
from binprobe.pcode.solving.solver import compare_ops

checker = GuardCapacityMismatchChecker()


def _make_ctx(ops, blocks, calls, length_multiplier=1):
    """Build a CheckContext, optionally overriding length_multiplier."""
    f = mkfunc(ops=ops, blocks=blocks, calls=calls)
    sinks = find_sinks(f)
    assert sinks, "no sink found in fixture"
    sink = sinks[0]
    allocs = find_allocations(f)
    cap_result = recover_capacity(f, sink, allocs=allocs)
    capacity, cap_source, cap_conf, cap_detail = cap_result
    assert capacity is not None, "no capacity recovered"

    dom = Dominators(f)
    cmp_list = compare_ops(f)

    slice_cache: dict = {}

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

    return CheckContext(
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
        length_multiplier=length_multiplier,
    )


def _fixture(cap, guard_const, length_multiplier):
    """malloc(cap) + if (n <= guard_const) memcpy(p, src, n) with multiplier."""
    return _make_ctx(
        ops=[
            op(0, "CALL", out="vp", addr="1000"),
            op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), const(guard_const)], addr="1008"),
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
                (0, "malloc", [const(cap)]),
                (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
            ]
        ),
        length_multiplier=length_multiplier,
    )


class TestProductSinkMultiplier:
    def test_multiplier_divides_capacity(self):
        # cap=256, guard<=128, mult=4. effective_cap=64. 128>64 → fires.
        ctx = _fixture(256, 128, 4)
        results = checker.check(ctx)
        assert len(results) == 1
        c = results[0]
        assert c["z3_status"] == "sat"
        assert c["alloc_size"] == 256
        # Witness and gap are scaled back to bytes.
        assert c["z3_witness"] > 256

    def test_multiplier_exact_fit_no_fire(self):
        # cap=256, guard<=64, mult=4. effective_cap=64. 64==64 → unsat.
        ctx = _fixture(256, 64, 4)
        results = checker.check(ctx)
        assert results == []

    def test_multiplier_1_unchanged(self):
        # cap=256, guard<=128, mult=1. 128<256 → no overflow without multiplier.
        ctx = _fixture(256, 128, 1)
        results = checker.check(ctx)
        assert results == []
