"""Unit tests for int_overflow building blocks: tracing, operand extraction,
wrap proof, and allocator discovery.

Split from test_int_overflow.py for the 400-line limit.
"""

from _int_overflow_fixtures import (
    COUNT_VN,
    SRC_VN,
    kcalloc_func,
    kmalloc_mult_func,
    malloc_mult_func,
    shift_func,
)
from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.solving.int_overflow import (
    _extract_operands,
    _find_alloc_with_arith,
    _prove_wrap,
    _trace_arith,
)


class TestTraceArith:
    def test_direct_mult(self):
        f = malloc_mult_func()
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
        f = shift_func()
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

    def test_shift_const_by_var_rejected(self):
        """Fix #4: const << var — the variable is the shift AMOUNT, not a fixed
        power-of-two multiplier, so there is no var*const to model. Skip."""
        arith = {"op": "INT_LEFT", "inputs": [{"const": 8, "size": 4}, {"vn": "v_count"}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN]), arith)
        assert result is None

    def test_shift_var_by_var_rejected(self):
        """var << var is not a fixed multiplier either."""
        arith = {"op": "INT_LEFT", "inputs": [{"vn": "v_count"}, {"vn": "v_src"}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN, SRC_VN]), arith)
        assert result is None

    def test_shift_var_by_const_still_works(self):
        """var << const stays a valid multiplier (regression guard for fix #4)."""
        arith = {"op": "INT_LEFT", "inputs": [{"vn": "v_count"}, {"const": 3, "size": 4}]}
        result = _extract_operands(mkfunc(varnodes=[COUNT_VN]), arith)
        assert result is not None
        var_vn, cval, var2, kind = result
        assert var_vn == "v_count"
        assert cval == 8  # 1 << 3
        assert var2 is None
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
        f = malloc_mult_func()
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 1
        assert infos[0]["callee"] == "malloc"
        assert infos[0]["const_factor"] == 16
        assert infos[0]["arith_kind"] == "INT_MULT"

    def test_kmalloc_mult(self):
        f = kmalloc_mult_func()
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 1
        assert infos[0]["callee"] == "kmalloc"

    def test_kcalloc_variable_count(self):
        f = kcalloc_func(count_const=None, size_const=32)
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 1
        assert infos[0]["callee"] == "kcalloc"
        assert infos[0]["const_factor"] == 32
        assert infos[0]["arith_kind"] == "INT_MULT"

    def test_kcalloc_both_const(self):
        f = kcalloc_func(count_const=8, size_const=32)
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 0

    def test_shift(self):
        f = shift_func(4)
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


class TestUnknownSizeSkip:
    """8.9r: varnode with no size → candidate skipped, not defaulted to 32-bit."""

    def test_product_alloc_none_size_skipped(self):
        """kcalloc(count, size) where count has no size in varnodes → skip."""
        f = mkfunc(
            ops=[op(0, "CALL", out="v_buf", addr="1000")],
            blocks=[blk(0, [], [], [0], start="00001000")],
            calls=_calls([(0, "kcalloc", [vn("v_count"), const(64), const(0)])]),
            varnodes=[],
        )
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 0

    def test_single_arg_none_size_skipped(self):
        """malloc(var * const) where var has no size in varnodes → skip."""
        f = mkfunc(
            ops=[
                op(0, "INT_MULT", out="v_sz", ins=[vn("v_nosiz"), const(64)]),
                op(1, "CALL", out="v_buf", addr="1000"),
            ],
            blocks=[blk(0, [], [], [0, 1], start="00001000")],
            calls=_calls([(1, "malloc", [vn("v_sz")])]),
            varnodes=[],
        )
        infos = _find_alloc_with_arith(f)
        assert len(infos) == 0


class TestZ3SafetyChecks:
    """8.9s: Z3 unknown must not suppress, and timeouts must be set."""

    def test_unsat_import_available(self):
        """int_overflow.py imports unsat from z3 (needed for == unsat check)."""
        from binprobe.pcode.solving import int_overflow

        assert hasattr(int_overflow, "unsat")

    def test_prove_wrap_has_timeout(self):
        """int_overflow_prove._prove_wrap sets timeout on Optimize."""
        import unittest.mock as mock

        with mock.patch("binprobe.pcode.solving.int_overflow_prove.Optimize") as MockOpt:
            inst = MockOpt.return_value
            inst.check.return_value = mock.MagicMock(__eq__=lambda s, o: True)
            from binprobe.pcode.solving.int_overflow_prove import _prove_wrap

            _prove_wrap("INT_MULT", 8, 32)
            inst.set.assert_called_once_with("timeout", 10000)
