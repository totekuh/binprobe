"""Tests for Z3-verified loop-copy overflow proofs."""

from _pcode_builders import blk, const, mkfunc, op, vn

from binprobe.pcode.analysis.dataflow import SliceTooLarge, backward_slice
from binprobe.pcode.ir.cfg import Dominators
from binprobe.pcode.solving.loop_helpers import z3_check_loop_bound
from binprobe.pcode.solving.loop_sinks import check_loop_sinks

PARAM = {
    "vn": "p0",
    "highvar": "param_1",
    "storage": {"description": "a0:4", "kind": "register"},
}


def _loop_blk(bid, pred, succ, ops, start=None, loop_header=False, back_edges=None):
    b = blk(bid, pred, succ, ops, start=start)
    if loop_header:
        b["loop_header"] = True
    if back_edges:
        b["back_edges"] = back_edges
    return b


def _guarded_loop_func(guard_const=64, capacity_for_test=None):
    """Loop with dominating guard: if (len < guard_const) { copy loop }."""
    ops = [
        op(0, "COPY", out="cnt_init", ins=(vn("p0"),)),
        op(1, "INT_LESS", out="guard_cond", ins=(vn("p0"), const(guard_const))),
        op(2, "CBRANCH", ins=(vn("label"), vn("guard_cond"))),
        # Block 1: loop header
        op(3, "MULTIEQUAL", out="counter", ins=(vn("cnt_init"), vn("cnt_dec"))),
        op(4, "MULTIEQUAL", out="dst_ptr", ins=(vn("dst_i"), vn("dst_inc"))),
        op(5, "MULTIEQUAL", out="src_ptr", ins=(vn("src_i"), vn("src_inc"))),
        op(6, "INT_NOTEQUAL", out="loop_cond", ins=(vn("counter"), const(0))),
        op(7, "CBRANCH", ins=(vn("label2"), vn("loop_cond"))),
        # Block 2: loop body
        op(8, "LOAD", out="loaded", ins=(const(0x1B1), vn("src_ptr"))),
        op(9, "STORE", ins=(const(0x1B1), vn("dst_ptr"), vn("loaded", size=1))),
        op(10, "PTRADD", out="dst_inc", ins=(vn("dst_ptr"), const(1), const(1))),
        op(11, "PTRADD", out="src_inc", ins=(vn("src_ptr"), const(1), const(1))),
        op(12, "INT_SUB", out="cnt_dec", ins=(vn("counter"), const(1))),
        op(13, "BRANCH", ins=(vn("label3"),)),
    ]
    blocks = [
        _loop_blk(0, [], [3, 1], [0, 1, 2], start="00001000"),
        _loop_blk(1, [0, 2], [3, 2], [3, 4, 5, 6, 7], loop_header=True),
        _loop_blk(2, [1], [1], [8, 9, 10, 11, 12, 13], back_edges=[[2, 1]]),
        _loop_blk(3, [0, 1], [], []),
    ]
    varnodes = [
        PARAM,
        {"vn": "dst_i", "highvar": "dst", "storage": {"description": "a1:4", "kind": "register"}},
        {"vn": "src_i", "highvar": "src", "storage": {"description": "a2:4", "kind": "register"}},
    ]
    return mkfunc(ops=ops, blocks=blocks, varnodes=varnodes)


def _make_branches_and_sliced(func):
    """Extract branches and build sliced closure from a Func."""
    from binprobe.pcode.ir.model import input_vn

    branches = []
    for fop in func.ops:
        if fop.get("op") != "CBRANCH":
            continue
        cbr_block = func.block_of_seq.get(fop["seq"])
        inputs = fop.get("inputs", [])
        cond_vn = input_vn(inputs[1]) if len(inputs) >= 2 else None
        succ = func.blocks_by_id.get(cbr_block, {}).get("succ", [])
        if len(succ) == 2 and cond_vn:
            branches.append((cbr_block, succ[0], succ[1], cond_vn))

    cache = {}
    _M = object()

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        cached = cache.get(key, _M)
        if cached is _M:
            try:
                cached, _ = backward_slice(func, start)
            except SliceTooLarge:
                cached = None
            cache[key] = cached
        return cached

    return branches, sliced


class TestZ3CheckLoopBound:
    def test_unbounded_no_branches(self):
        result = z3_check_loop_bound(None, "v0", 1, None, [], None, 64, 1, 64)
        assert result == "unbounded"

    def test_tight_guard_suppresses(self):
        func = _guarded_loop_func(guard_const=64)
        dom = Dominators(func)
        branches, sliced = _make_branches_and_sliced(func)
        result = z3_check_loop_bound(func, "cnt_init", 1, dom, branches, sliced, 64, 1, 64)
        assert result == "tight"

    def test_loose_guard_returns_witness(self):
        func = _guarded_loop_func(guard_const=128)
        dom = Dominators(func)
        branches, sliced = _make_branches_and_sliced(func)
        result = z3_check_loop_bound(func, "cnt_init", 1, dom, branches, sliced, 64, 1, 64)
        assert isinstance(result, dict)
        assert result["witness"] > 64
        assert result["guard_const"] == 128

    def test_no_capacity_with_guard_is_unknown(self):
        """Fix #3: guard present but capacity unknown -> 'unknown_capacity', not 'tight'.

        A guard restricts the counter, but with no recovered buffer size we
        cannot prove it safe — surface low-confidence rather than drop.
        """
        func = _guarded_loop_func(guard_const=64)
        dom = Dominators(func)
        branches, sliced = _make_branches_and_sliced(func)
        result = z3_check_loop_bound(func, "cnt_init", 1, dom, branches, sliced, 0, 1, 64)
        assert result == "unknown_capacity"


class TestZ3LoopSinksIntegration:
    def test_unbounded_loop_has_z3_sat(self):
        ops = [
            op(0, "COPY", out="cnt_init", ins=(vn("p0"),)),
            # Block 1: loop header
            op(1, "MULTIEQUAL", out="counter", ins=(vn("cnt_init"), vn("cnt_dec"))),
            op(2, "MULTIEQUAL", out="dst_ptr", ins=(vn("dst_i"), vn("dst_inc"))),
            op(3, "MULTIEQUAL", out="src_ptr", ins=(vn("src_i"), vn("src_inc"))),
            op(4, "INT_NOTEQUAL", out="loop_cond", ins=(vn("counter"), const(0))),
            op(5, "CBRANCH", ins=(vn("label2"), vn("loop_cond"))),
            # Block 2: loop body
            op(6, "LOAD", out="loaded", ins=(const(0x1B1), vn("src_ptr"))),
            op(7, "STORE", ins=(const(0x1B1), vn("dst_ptr"), vn("loaded", size=1))),
            op(8, "PTRADD", out="dst_inc", ins=(vn("dst_ptr"), const(1), const(1))),
            op(9, "PTRADD", out="src_inc", ins=(vn("src_ptr"), const(1), const(1))),
            op(10, "INT_SUB", out="cnt_dec", ins=(vn("counter"), const(1))),
            op(11, "BRANCH", ins=(vn("label3"),)),
        ]
        blocks = [
            _loop_blk(0, [], [1], [0], start="00001000"),
            _loop_blk(1, [0, 2], [3, 2], [1, 2, 3, 4, 5], loop_header=True),
            _loop_blk(2, [1], [1], [6, 7, 8, 9, 10, 11], back_edges=[[2, 1]]),
            _loop_blk(3, [1], [], []),
        ]
        varnodes = [
            PARAM,
            {
                "vn": "dst_i",
                "highvar": "dst",
                "storage": {"description": "a1:4", "kind": "register"},
            },
            {
                "vn": "src_i",
                "highvar": "src",
                "storage": {"description": "a2:4", "kind": "register"},
            },
        ]
        func = mkfunc(ops=ops, blocks=blocks, varnodes=varnodes)
        dom = Dominators(func)
        cands = check_loop_sinks(func, dom=dom)
        assert len(cands) == 1
        assert cands[0]["z3_status"] == "sat"
        assert cands[0]["z3_witness"] is not None

    def test_guarded_loop_no_capacity_low_confidence(self):
        """Fix #3: guarded loop with no recovered capacity -> 1 low-confidence finding.

        Previously dropped ('tight'). Now it is surfaced unverified: no Z3
        'sat', capacity 0 (tier resolves to suspected/low), detection demoted
        below high.
        """
        func = _guarded_loop_func(guard_const=64)
        dom = Dominators(func)
        branches, sliced = _make_branches_and_sliced(func)
        cands = check_loop_sinks(func, dom=dom, branches=branches, sliced=sliced)
        assert len(cands) == 1
        c = cands[0]
        assert c["alloc_size"] == 0
        assert c["z3_status"] == "not_applicable"
        assert c["detection_confidence"] != "high"
        assert "capacity unknown" in c["guard_check"]


class TestCounterWidthBits:
    def test_32bit_counter_uses_32bit_width(self):
        """Counter varnode with size=4 passes width_bits=32 to Z3."""
        import unittest.mock as mock

        param_32 = {
            "vn": "p0",
            "highvar": "param_1",
            "size": 4,
            "storage": {"description": "a0:4", "kind": "register"},
        }
        func = _guarded_loop_func(guard_const=64)
        func.varnodes["p0"] = param_32
        func.varnodes["cnt_init"] = {"vn": "cnt_init", "size": 4}
        dom = Dominators(func)
        branches, sliced = _make_branches_and_sliced(func)

        with mock.patch(
            "binprobe.pcode.solving.loop_sinks.z3_check_loop_bound",
            wraps=z3_check_loop_bound,
        ) as mock_z3:
            check_loop_sinks(func, dom=dom, branches=branches, sliced=sliced)
            assert mock_z3.called
            call_args = mock_z3.call_args
            assert call_args[0][8] == 32  # width_bits positional arg

    def test_default_width_when_no_size(self):
        """Counter varnode without size defaults to 64-bit."""
        import unittest.mock as mock

        func = _guarded_loop_func(guard_const=64)
        dom = Dominators(func)
        branches, sliced = _make_branches_and_sliced(func)

        with mock.patch(
            "binprobe.pcode.solving.loop_sinks.z3_check_loop_bound",
            wraps=z3_check_loop_bound,
        ) as mock_z3:
            check_loop_sinks(func, dom=dom, branches=branches, sliced=sliced)
            assert mock_z3.called
            call_args = mock_z3.call_args
            assert call_args[0][8] == 64  # default width_bits
