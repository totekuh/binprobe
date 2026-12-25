"""Unit tests for the loop-copy overflow checker."""

from binprobe.pcode.ir.cfg import Dominators
from binprobe.pcode.solving.loop_helpers import counter_is_variable
from binprobe.pcode.solving.loop_sinks import (
    _copy_stores_in_block,
    _loop_counter,
    _loop_info,
    check_loop_sinks,
)

from .._pcode_builders import blk, const, mkfunc, op, vn

# ---------------------------------------------------------------------------
# Shared builder: a minimal copy-loop function
# ---------------------------------------------------------------------------

PARAM = {
    "vn": "p0",
    "highvar": "param_1",
    "storage": {"description": "a0:4", "kind": "register"},
}


def _loop_blk(bid, pred, succ, ops_list, loop_header=False, back_edges=None, start=None):
    """Block builder with loop_header and back_edges fields."""
    b = blk(bid, pred, succ, ops_list, start=start)
    if loop_header:
        b["loop_header"] = True
    if back_edges:
        b["back_edges"] = back_edges
    return b


def _basic_loop_func(*, guarded=False, constant_counter=False):
    """Two-block copy loop: header + body.

    Block 0: entry, optional guard CBRANCH
    Block 1: loop header (MULTIEQUAL, CBRANCH)
    Block 2: loop body (LOAD, STORE, counter decrement, back-edge)
    Block 3: exit
    """
    ops = [
        # Block 0: entry
        op(0, "COPY", out="cnt_init", ins=(vn("p0"),)),
    ]
    block0_ops = [0]
    b0_succ = [1]

    if guarded:
        ops.append(op(1, "INT_LESS", out="guard_cond", ins=(vn("p0"), const(64))))
        ops.append(op(2, "CBRANCH", ins=(vn("label"), vn("guard_cond"))))
        block0_ops = [0, 1, 2]
        b0_succ = [3, 1]  # false=exit, true=loop (upper bound: p0 < 64)
        next_seq = 3
    else:
        next_seq = 1

    if constant_counter:
        ops[0] = op(0, "COPY", out="cnt_init", ins=(const(10),))

    # Block 1: loop header
    phi_seq = next_seq
    ops.append(op(phi_seq, "MULTIEQUAL", out="counter", ins=(vn("cnt_init"), vn("cnt_dec"))))
    ops.append(op(phi_seq + 1, "MULTIEQUAL", out="dst_ptr", ins=(vn("dst_init"), vn("dst_inc"))))
    ops.append(op(phi_seq + 2, "MULTIEQUAL", out="src_ptr", ins=(vn("src_init"), vn("src_inc"))))
    ops.append(op(phi_seq + 3, "INT_NOTEQUAL", out="loop_cond", ins=(vn("counter"), const(0))))
    ops.append(op(phi_seq + 4, "CBRANCH", ins=(vn("label2"), vn("loop_cond"))))
    header_ops = list(range(phi_seq, phi_seq + 5))

    # Block 2: loop body
    body_start = phi_seq + 5
    ops.append(op(body_start, "LOAD", out="loaded", ins=(const(0x1B1), vn("src_ptr"))))
    ops.append(
        op(body_start + 1, "STORE", ins=(const(0x1B1), vn("dst_ptr"), vn("loaded", size=8)))
    )
    ops.append(
        op(body_start + 2, "PTRADD", out="dst_inc", ins=(vn("dst_ptr"), const(1), const(8)))
    )
    ops.append(
        op(body_start + 3, "PTRADD", out="src_inc", ins=(vn("src_ptr"), const(1), const(8)))
    )
    ops.append(op(body_start + 4, "INT_SUB", out="cnt_dec", ins=(vn("counter"), const(1))))
    ops.append(op(body_start + 5, "BRANCH", ins=(vn("label3"),)))
    body_ops = list(range(body_start, body_start + 6))

    blocks = [
        _loop_blk(0, [], b0_succ, block0_ops, start="00001000"),
        _loop_blk(1, [0, 2], [3, 2], header_ops, loop_header=True),
        _loop_blk(2, [1], [1], body_ops, back_edges=[[2, 1]]),
        _loop_blk(3, [1], [], []),
    ]
    if guarded:
        blocks[0] = _loop_blk(0, [], b0_succ, block0_ops, start="00001000")
        blocks[1] = _loop_blk(1, [0, 2], [3, 2], header_ops, loop_header=True)
        blocks[3] = _loop_blk(3, [0, 1], [], [])

    varnodes = [
        PARAM,
        {
            "vn": "dst_init",
            "highvar": "dst",
            "storage": {"description": "a1:4", "kind": "register"},
        },
        {
            "vn": "src_init",
            "highvar": "src",
            "storage": {"description": "a2:4", "kind": "register"},
        },
    ]
    return mkfunc(ops=ops, blocks=blocks, varnodes=varnodes)


# ---------------------------------------------------------------------------
# Tests: _loop_info
# ---------------------------------------------------------------------------


class TestLoopInfo:
    def test_basic_loop(self):
        func = _basic_loop_func()
        loops = _loop_info(func)
        assert (1, 2) in loops

    def test_no_loops(self):
        func = mkfunc(
            ops=[op(0, "COPY", out="x", ins=(const(1),))],
            blocks=[blk(0, [], [], [0])],
        )
        assert _loop_info(func) == []

    def test_self_loop(self):
        ops = [
            op(0, "MULTIEQUAL", out="cnt", ins=(vn("p0"), vn("dec"))),
            op(1, "LOAD", out="data", ins=(const(0x1B1), vn("src"))),
            op(2, "STORE", ins=(const(0x1B1), vn("dst"), vn("data", size=4))),
            op(3, "INT_SUB", out="dec", ins=(vn("cnt"), const(1))),
            op(4, "INT_NOTEQUAL", out="cond", ins=(vn("cnt"), const(0))),
            op(5, "CBRANCH", ins=(vn("lbl"), vn("cond"))),
        ]
        blocks = [
            _loop_blk(0, [0], [1, 0], [0, 1, 2, 3, 4, 5], loop_header=True, back_edges=[[0, 0]]),
            _loop_blk(1, [0], [], []),
        ]
        func = mkfunc(ops=ops, blocks=blocks, varnodes=[PARAM])
        loops = _loop_info(func)
        assert (0, 0) in loops


# ---------------------------------------------------------------------------
# Tests: _copy_stores_in_block
# ---------------------------------------------------------------------------


class TestCopyStores:
    def test_copy_store_detected(self):
        func = _basic_loop_func()
        stores = _copy_stores_in_block(func, 2)
        assert len(stores) == 1
        assert stores[0][1] == 8  # 8-byte store

    def test_non_copy_store_ignored(self):
        ops = [
            op(0, "STORE", ins=(const(0x1B1), vn("dst"), const(42, size=4))),
        ]
        blocks = [blk(0, [], [], [0])]
        func = mkfunc(ops=ops, blocks=blocks)
        assert _copy_stores_in_block(func, 0) == []

    def test_multi_store(self):
        ops = [
            op(0, "LOAD", out="d1", ins=(const(0x1B1), vn("s1"))),
            op(1, "LOAD", out="d2", ins=(const(0x1B1), vn("s2"))),
            op(2, "STORE", ins=(const(0x1B1), vn("dst1"), vn("d1", size=4))),
            op(3, "STORE", ins=(const(0x1B1), vn("dst2"), vn("d2", size=4))),
        ]
        blocks = [blk(0, [], [], [0, 1, 2, 3])]
        func = mkfunc(ops=ops, blocks=blocks)
        stores = _copy_stores_in_block(func, 0)
        assert len(stores) == 2
        assert sum(s for _, s in stores) == 8


# ---------------------------------------------------------------------------
# Tests: _loop_counter
# ---------------------------------------------------------------------------


class TestLoopCounter:
    def test_basic_counter(self):
        func = _basic_loop_func()
        dom = Dominators(func)
        result = _loop_counter(func, 1, 2, dom)
        assert result is not None
        initial_vn, cmp_op, cmp_const, bound_vn = result
        assert initial_vn == "cnt_init"
        assert cmp_op == "INT_NOTEQUAL"
        assert cmp_const == 0
        assert bound_vn is None  # bound is a constant, not a varnode


# ---------------------------------------------------------------------------
# Tests: _counter_is_variable
# ---------------------------------------------------------------------------


class TestCounterVariable:
    def test_param_is_variable(self):
        func = _basic_loop_func()
        assert counter_is_variable(func, "cnt_init") is True

    def test_constant_not_variable(self):
        func = _basic_loop_func(constant_counter=True)
        assert counter_is_variable(func, "cnt_init") is False


# ---------------------------------------------------------------------------
# Tests: check_loop_sinks (integration)
# ---------------------------------------------------------------------------


class TestCheckLoopSinks:
    def test_unguarded_loop_detected(self):
        func = _basic_loop_func()
        dom = Dominators(func)
        candidates = check_loop_sinks(func, dom=dom)
        assert len(candidates) == 1
        c = candidates[0]
        assert c["guard_type"] == "loop_copy"
        assert c["sink_type"] == "loop_copy"
        assert c["loop_store_size"] == 8
        assert c["loop_block"] == 2
        assert c["z3_status"] == "sat"
        assert c["z3_witness"] is not None

    def test_guarded_loop_no_capacity_low_confidence(self):
        """Fix #3: guarded loop, no recoverable capacity -> low-confidence, not dropped."""
        func = _basic_loop_func(guarded=True)
        dom = Dominators(func)
        branches = []
        for fop in func.ops:
            if fop.get("op") == "CBRANCH":
                from binprobe.pcode.ir.model import input_vn

                cbr_block = func.block_of_seq.get(fop["seq"])
                inputs = fop.get("inputs", [])
                cond_vn = input_vn(inputs[1]) if len(inputs) >= 2 else None
                succ = func.blocks_by_id.get(cbr_block, {}).get("succ", [])
                if len(succ) == 2 and cond_vn:
                    branches.append((cbr_block, succ[0], succ[1], cond_vn))

        from binprobe.pcode.analysis.dataflow import SliceTooLarge, backward_slice

        cache: dict = {}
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

        candidates = check_loop_sinks(func, dom=dom, branches=branches, sliced=sliced)
        assert len(candidates) == 1
        assert candidates[0]["alloc_size"] == 0
        assert candidates[0]["z3_status"] == "not_applicable"

    def test_constant_counter_suppressed(self):
        func = _basic_loop_func(constant_counter=True)
        dom = Dominators(func)
        candidates = check_loop_sinks(func, dom=dom)
        assert len(candidates) == 0

    def test_self_loop_detected(self):
        ops = [
            op(0, "MULTIEQUAL", out="cnt", ins=(vn("p0"), vn("dec"))),
            op(1, "LOAD", out="data", ins=(const(0x1B1), vn("src"))),
            op(2, "STORE", ins=(const(0x1B1), vn("dst"), vn("data", size=4))),
            op(3, "INT_SUB", out="dec", ins=(vn("cnt"), const(1))),
            op(4, "INT_NOTEQUAL", out="cond", ins=(vn("cnt"), const(0))),
            op(5, "CBRANCH", ins=(vn("lbl"), vn("cond"))),
        ]
        blocks = [
            _loop_blk(0, [0], [1, 0], [0, 1, 2, 3, 4, 5], loop_header=True, back_edges=[[0, 0]]),
            _loop_blk(1, [0], [], []),
        ]
        func = mkfunc(ops=ops, blocks=blocks, varnodes=[PARAM])
        dom = Dominators(func)
        candidates = check_loop_sinks(func, dom=dom)
        assert len(candidates) == 1
        assert candidates[0]["loop_block"] == 0

    def test_no_copy_store_no_finding(self):
        ops = [
            op(0, "MULTIEQUAL", out="cnt", ins=(vn("p0"), vn("dec"))),
            op(1, "STORE", ins=(const(0x1B1), vn("dst"), const(42, size=4))),
            op(2, "INT_SUB", out="dec", ins=(vn("cnt"), const(1))),
            op(3, "INT_NOTEQUAL", out="cond", ins=(vn("cnt"), const(0))),
            op(4, "CBRANCH", ins=(vn("lbl"), vn("cond"))),
        ]
        blocks = [
            _loop_blk(0, [0], [1, 0], [0, 1, 2, 3, 4], loop_header=True, back_edges=[[0, 0]]),
            _loop_blk(1, [0], [], []),
        ]
        func = mkfunc(ops=ops, blocks=blocks, varnodes=[PARAM])
        dom = Dominators(func)
        candidates = check_loop_sinks(func, dom=dom)
        assert len(candidates) == 0

    def test_int_less_condition(self):
        """INT_LESS loop condition (pointer compare pattern)."""
        ops = [
            op(0, "COPY", out="cnt_init", ins=(vn("p0"),)),
            # Header
            op(1, "MULTIEQUAL", out="idx", ins=(vn("cnt_init"), vn("idx_inc"))),
            op(2, "MULTIEQUAL", out="dst_p", ins=(vn("dst_i"), vn("dst_n"))),
            op(3, "MULTIEQUAL", out="src_p", ins=(vn("src_i"), vn("src_n"))),
            op(4, "INT_LESS", out="lt_cond", ins=(vn("idx"), vn("p0"))),
            op(5, "CBRANCH", ins=(vn("lbl"), vn("lt_cond"))),
            # Body
            op(6, "LOAD", out="val", ins=(const(0x1B1), vn("src_p"))),
            op(7, "STORE", ins=(const(0x1B1), vn("dst_p"), vn("val", size=1))),
            op(8, "INT_ADD", out="idx_inc", ins=(vn("idx"), const(1))),
            op(9, "PTRADD", out="dst_n", ins=(vn("dst_p"), const(1), const(1))),
            op(10, "PTRADD", out="src_n", ins=(vn("src_p"), const(1), const(1))),
            op(11, "BRANCH", ins=(vn("lbl2"),)),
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
        candidates = check_loop_sinks(func, dom=dom)
        assert len(candidates) == 1
        assert candidates[0]["loop_store_size"] == 1

    def test_mismatched_stride_suppressed(self):
        """Constant dest stride not matching store size (struct iteration)."""
        ops = [
            op(0, "COPY", out="cnt_init", ins=(vn("p0"),)),
            # Header
            op(1, "MULTIEQUAL", out="counter", ins=(vn("cnt_init"), vn("cnt_dec"))),
            op(2, "MULTIEQUAL", out="dst_ptr", ins=(vn("dst_i"), vn("dst_inc"))),
            op(3, "MULTIEQUAL", out="src_ptr", ins=(vn("src_i"), vn("src_inc"))),
            op(4, "INT_NOTEQUAL", out="loop_cond", ins=(vn("counter"), const(0))),
            op(5, "CBRANCH", ins=(vn("lbl"), vn("loop_cond"))),
            # Body: LOAD+STORE but dest advances by 64 (struct size), store=8
            op(6, "LOAD", out="loaded", ins=(const(0x1B1), vn("src_ptr"))),
            op(7, "STORE", ins=(const(0x1B1), vn("dst_ptr"), vn("loaded", size=8))),
            op(8, "INT_ADD", out="dst_inc", ins=(vn("dst_ptr"), const(64))),
            op(9, "INT_ADD", out="src_inc", ins=(vn("src_ptr"), const(64))),
            op(10, "INT_SUB", out="cnt_dec", ins=(vn("counter"), const(1))),
            op(11, "BRANCH", ins=(vn("lbl2"),)),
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
        candidates = check_loop_sinks(func, dom=dom)
        assert len(candidates) == 0
