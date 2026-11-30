"""Unit tests for int_overflow building blocks: tracing, operand extraction,
wrap proof, and allocator discovery.

Split from test_int_overflow.py for the 400-line limit.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.solving.int_overflow import (
    _extract_operands,
    _find_alloc_with_arith,
    _prove_wrap,
    _trace_arith,
)

COUNT_VN = {
    "vn": "v_count",
    "highvar": "param_1",
    "size": 4,
    "storage": {"description": "a0:4", "kind": "register"},
}
SRC_VN = {
    "vn": "v_src",
    "highvar": "param_2",
    "size": 4,
    "storage": {"description": "a1:4", "kind": "register"},
}


def _malloc_mult_func(const_factor=16):
    return mkfunc(
        ops=[
            op(0, "INT_MULT", out="v_size", ins=[vn("v_count"), const(const_factor)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN],
    )


def _kmalloc_mult_func(const_factor=16):
    return mkfunc(
        ops=[
            op(0, "INT_MULT", out="v_size", ins=[vn("v_count"), const(const_factor)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "kmalloc", [vn("v_size"), const(0xCC0)])]),
        varnodes=[COUNT_VN],
    )


def _kcalloc_func(count_const=None, size_const=32):
    count_arg = const(count_const) if count_const is not None else vn("v_count")
    size_arg = const(size_const) if size_const is not None else vn("v_count")
    return mkfunc(
        ops=[op(0, "CALL", out="v_buf", addr="1000")],
        blocks=[blk(0, [], [], [0], start="00001000")],
        calls=_calls([(0, "kcalloc", [count_arg, size_arg, const(0)])]),
        varnodes=[COUNT_VN],
    )


def _shift_func(shift_amount=4):
    return mkfunc(
        ops=[
            op(0, "INT_LEFT", out="v_size", ins=[vn("v_count"), const(shift_amount)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN],
    )


class TestTraceArith:
    def test_direct_mult(self):
        f = _malloc_mult_func()
        arith, _ = _trace_arith(f, "v_size")
        assert arith is not None
        assert arith["op"] == "INT_MULT"

    def test_through_copy(self):
        f = mkfunc(
            ops=[
                op(0, "INT_MULT", out="v_raw", ins=[vn("v_count"), const(16)]),
                op(1, "COPY", out="v_size", ins=[vn("v_raw")]),
                op(2, "CALL", out="v_buf", addr="1000"),
            ],
            blocks=[blk(0, [], [], [0, 1, 2], start="00001000")],
            calls=_calls([(2, "malloc", [vn("v_size")])]),
            varnodes=[COUNT_VN],
        )
        arith, _ = _trace_arith(f, "v_size")
        assert arith is not None
        assert arith["op"] == "INT_MULT"

    def test_no_arith(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v_buf", addr="1000")],
            blocks=[blk(0, [], [], [0], start="00001000")],
            calls=_calls([(0, "malloc", [vn("v_count")])]),
            varnodes=[COUNT_VN],
        )
        arith, _ = _trace_arith(f, "v_count")
        assert arith is None

    def test_shift(self):
        f = _shift_func()
        arith, _ = _trace_arith(f, "v_size")
        assert arith is not None
        assert arith["op"] == "INT_LEFT"

    def test_mult_under_add(self):
        f = mkfunc(
            ops=[
                op(0, "INT_MULT", out="v_prod", ins=[vn("v_count"), const(16)]),
                op(1, "INT_ADD", out="v_size", ins=[vn("v_src"), vn("v_prod")]),
                op(2, "CALL", out="v_buf", addr="1000"),
            ],
            blocks=[blk(0, [], [], [0, 1, 2], start="00001000")],
            calls=_calls([(2, "malloc", [vn("v_size")])]),
            varnodes=[COUNT_VN, SRC_VN],
        )
        arith, _ = _trace_arith(f, "v_size")
        assert arith is not None
        assert arith["op"] == "INT_MULT"

    def test_mult_under_nested_add(self):
        f = mkfunc(
            ops=[
                op(0, "INT_MULT", out="v_prod", ins=[vn("v_count"), const(4)]),
                op(1, "INT_ADD", out="v_inner", ins=[vn("v_src"), vn("v_prod")]),
                op(2, "INT_ADD", out="v_size", ins=[vn("v_src"), vn("v_inner")]),
                op(3, "CALL", out="v_buf", addr="1000"),
            ],
            blocks=[blk(0, [], [], [0, 1, 2, 3], start="00001000")],
            calls=_calls([(3, "malloc", [vn("v_size")])]),
            varnodes=[COUNT_VN, SRC_VN],
        )
        arith, _ = _trace_arith(f, "v_size")
        assert arith is not None
        assert arith["op"] == "INT_MULT"

    def test_add_var_const_still_returns_add(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v_size", ins=[vn("v_count"), const(264)]),
                op(1, "CALL", out="v_buf", addr="1000"),
            ],
            blocks=[blk(0, [], [], [0, 1], start="00001000")],
            calls=_calls([(1, "malloc", [vn("v_size")])]),
            varnodes=[COUNT_VN],
        )
        arith, _ = _trace_arith(f, "v_size")
        assert arith is not None
        assert arith["op"] == "INT_ADD"


class TestExtractOperands:
    def test_one_const_one_var(self):
        arith = {"op": "INT_MULT", "inputs": [{"vn": "v_count"}, {"const": 16, "size": 4}]}
        result = _extract_operands(mkfunc(ops=[], varnodes=[COUNT_VN]), arith)
        assert result is not None
        var_vn, cval, var2, kind = result
        assert var_vn == "v_count"
        assert cval == 16
        assert var2 is None
        assert kind == "INT_MULT"

    def test_both_const(self):
        arith = {"op": "INT_MULT", "inputs": [{"const": 8, "size": 4}, {"const": 16, "size": 4}]}
        result = _extract_operands(mkfunc(), arith)
        assert result is None

    def test_mult_by_one(self):
        arith = {"op": "INT_MULT", "inputs": [{"vn": "v_count"}, {"const": 1, "size": 4}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN]), arith)
        assert result is None

    def test_add_zero(self):
        arith = {"op": "INT_ADD", "inputs": [{"vn": "v_count"}, {"const": 0, "size": 4}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN]), arith)
        assert result is None

    def test_shift_becomes_mult(self):
        arith = {"op": "INT_LEFT", "inputs": [{"vn": "v_count"}, {"const": 4, "size": 4}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN]), arith)
        assert result is not None
        _, cval, _, kind = result
        assert cval == 16
        assert kind == "INT_MULT"

    def test_both_variable_mult(self):
        arith = {"op": "INT_MULT", "inputs": [{"vn": "v_count"}, {"vn": "v_src"}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN, SRC_VN]), arith)
        assert result is not None
        v1, cval, v2, kind = result
        assert v1 == "v_count"
        assert cval is None
        assert v2 == "v_src"
        assert kind == "INT_MULT"

    def test_both_variable_add_accepted(self):
        arith = {"op": "INT_ADD", "inputs": [{"vn": "v_count"}, {"vn": "v_src"}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN, SRC_VN]), arith)
        assert result is not None
        v1, cval, v2, kind = result
        assert v1 == "v_count"
        assert cval is None
        assert v2 == "v_src"
        assert kind == "INT_ADD"

    def test_add_high_bit_const_rejected(self):
        """0xFFFFFFFC (= -4) is subtraction, not overflow-prone addition."""
        arith = {"op": "INT_ADD", "inputs": [{"vn": "v_count"}, {"const": 0xFFFFFFFC, "size": 4}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN]), arith)
        assert result is None

    def test_add_high_bit_const_other_order_rejected(self):
        """Constant in first input position, same subtraction pattern."""
        arith = {"op": "INT_ADD", "inputs": [{"const": 0xFFFFFFF0, "size": 4}, {"vn": "v_count"}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN]), arith)
        assert result is None

    def test_add_just_below_high_bit_accepted(self):
        """0x7FFFFFFF has high bit clear — still a true addition."""
        arith = {"op": "INT_ADD", "inputs": [{"vn": "v_count"}, {"const": 0x7FFFFFFF, "size": 4}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN]), arith)
        assert result is not None
        _, cval, _, kind = result
        assert cval == 0x7FFFFFFF
        assert kind == "INT_ADD"


class TestProveWrap:
    def test_mult_32bit(self):
        result = _prove_wrap("INT_MULT", 16, 32)
        assert result is not None
        assert result["wrapped_size"] < 256
        assert result["witness_input"] > ((2**32 - 1) // 16)

    def test_mult_64bit(self):
        result = _prove_wrap("INT_MULT", 16, 64)
        assert result is not None
        assert result["wrapped_size"] < 256
        assert result["witness_input"] > ((2**64 - 1) // 16)

    def test_add_32bit(self):
        result = _prove_wrap("INT_ADD", 1024, 32)
        assert result is not None
        assert result["wrapped_size"] < 256

    def test_both_var_mult_32bit(self):
        result = _prove_wrap("INT_MULT", None, 32)
        assert result is not None
        assert result["wrapped_size"] < 256
        assert "witness_input2" in result

    def test_both_var_add_32bit(self):
        result = _prove_wrap("INT_ADD", None, 32)
        assert result is not None
        assert result["wrapped_size"] < 256
        assert "witness_input2" in result
        assert result["witness_input"] > 256
        assert result["witness_input2"] > 256

    def test_mult_by_one_no_wrap(self):
        result = _prove_wrap("INT_MULT", 1, 32)
        assert result is None


class TestFindAllocWithArith:
    def test_malloc_mult(self):
        f = _malloc_mult_func()
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 1
        assert infos[0]["callee"] == "malloc"
        assert infos[0]["const_factor"] == 16
        assert infos[0]["arith_kind"] == "INT_MULT"

    def test_kmalloc_mult(self):
        f = _kmalloc_mult_func()
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 1
        assert infos[0]["callee"] == "kmalloc"

    def test_kcalloc_variable_count(self):
        f = _kcalloc_func(count_const=None, size_const=32)
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 1
        assert infos[0]["callee"] == "kcalloc"
        assert infos[0]["const_factor"] == 32
        assert infos[0]["arith_kind"] == "INT_MULT"

    def test_kcalloc_both_const(self):
        f = _kcalloc_func(count_const=8, size_const=32)
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 0

    def test_shift(self):
        f = _shift_func(4)
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 1
        assert infos[0]["const_factor"] == 16
        assert infos[0]["arith_kind"] == "INT_MULT"

    def test_no_alloc(self):
        f = mkfunc(
            ops=[op(0, "INT_MULT", out="v_x", ins=[vn("v_count"), const(16)])],
            blocks=[blk(0, [], [], [0], start="00001000")],
            varnodes=[COUNT_VN],
        )
        assert _find_alloc_with_arith(f) == []

    def test_const_size_alloc(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v_buf", addr="1000")],
            blocks=[blk(0, [], [], [0], start="00001000")],
            calls=_calls([(0, "malloc", [const(1024)])]),
            varnodes=[],
        )
        assert _find_alloc_with_arith(f) == []
