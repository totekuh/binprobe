"""Boundary and edge-case tests for integer overflow checker.

Tests safe_max off-by-one (8.5a-c), high-bit subtraction (8.1d),
and large shift (8.6c) fixes. Split from test_int_overflow.py for
400-line limit.
"""

from _int_overflow_fixtures import COUNT_VN, HEIGHT_VN, malloc_add_func, shift_func
from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.solving.int_overflow import check_int_overflow


def _malloc_mult_guarded(const_factor, guard_const):
    """malloc(count * const_factor) with guard ``count < guard_const``."""
    return mkfunc(
        ops=[
            op(0, "INT_LESS", out="v_cmp", ins=[vn("v_count"), const(guard_const)]),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")]),
            op(2, "INT_MULT", out="v_size", ins=[vn("v_count"), const(const_factor)]),
            op(3, "CALL", out="v_buf", addr="1000"),
            op(4, "COPY", out="v_ret", ins=[const(0)]),
        ],
        blocks=[
            blk(0, [], [2, 1], [0, 1], start="00001000"),
            blk(1, [0], [], [2, 3]),
            blk(2, [0], [], [4]),
        ],
        calls=_calls([(3, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN],
    )


def _malloc_both_var_one_guard(guard_a=True):
    """malloc(height * count) with guard on only one operand."""
    guard_vn = "v_count" if guard_a else "v_height"
    return mkfunc(
        ops=[
            op(0, "INT_LESS", out="v_cmp", ins=[vn(guard_vn), const(0x100)]),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")]),
            op(2, "INT_MULT", out="v_prod", ins=[vn("v_count", 4), vn("v_height", 4)]),
            op(3, "INT_SEXT", out="v_size", ins=[vn("v_prod", 4)]),
            op(4, "CALL", out="v_buf", addr="1000"),
            op(5, "COPY", out="v_ret", ins=[const(0)]),
        ],
        blocks=[
            blk(0, [], [2, 1], [0, 1], start="00001000"),
            blk(1, [0], [], [2, 3, 4]),
            blk(2, [0], [], [5]),
        ],
        calls=_calls([(4, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN, HEIGHT_VN],
    )


def _malloc_both_var_both_guard():
    """malloc(height * count) with guards on BOTH operands."""
    return mkfunc(
        ops=[
            op(0, "INT_LESS", out="v_cmp1", ins=[vn("v_count"), const(0x100)]),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp1")]),
            op(2, "INT_LESS", out="v_cmp2", ins=[vn("v_height"), const(0x100)]),
            op(3, "CBRANCH", ins=[vn("v_target2"), vn("v_cmp2")]),
            op(4, "INT_MULT", out="v_prod", ins=[vn("v_count", 4), vn("v_height", 4)]),
            op(5, "INT_SEXT", out="v_size", ins=[vn("v_prod", 4)]),
            op(6, "CALL", out="v_buf", addr="1000"),
            op(7, "COPY", out="v_ret", ins=[const(0)]),
        ],
        blocks=[
            blk(0, [], [3, 1], [0, 1], start="00001000"),
            blk(1, [0], [3, 2], [2, 3]),
            blk(2, [1], [], [4, 5, 6]),
            blk(3, [0, 1], [], [7]),
        ],
        calls=_calls([(6, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN, HEIGHT_VN],
    )


def _malloc_both_var_sqrt_boundary_guard():
    """malloc(height * count) with guards at exactly sqrt(2^32)+1 = 65537.

    Max var value = 65536. 65536 × 65536 = 2^32, which wraps to 0.
    The old safe_max (65536) would wrongly suppress; the corrected
    safe_max (65535) correctly lets this fire.
    """
    return mkfunc(
        ops=[
            op(0, "INT_LESS", out="v_cmp1", ins=[vn("v_count"), const(65537)]),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp1")]),
            op(2, "INT_LESS", out="v_cmp2", ins=[vn("v_height"), const(65537)]),
            op(3, "CBRANCH", ins=[vn("v_target2"), vn("v_cmp2")]),
            op(4, "INT_MULT", out="v_prod", ins=[vn("v_count", 4), vn("v_height", 4)]),
            op(5, "INT_SEXT", out="v_size", ins=[vn("v_prod", 4)]),
            op(6, "CALL", out="v_buf", addr="1000"),
            op(7, "COPY", out="v_ret", ins=[const(0)]),
        ],
        blocks=[
            blk(0, [], [3, 1], [0, 1], start="00001000"),
            blk(1, [0], [3, 2], [2, 3]),
            blk(2, [1], [], [4, 5, 6]),
            blk(3, [0, 1], [], [7]),
        ],
        calls=_calls([(6, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN, HEIGHT_VN],
    )


def _malloc_both_var_sqrt_boundary_guard():
    """malloc(height * count) with guards at exactly sqrt(2^32)+1 = 65537.

    Max var value = 65536. 65536 * 65536 = 2^32, which wraps to 0.
    The old safe_max (65536) would wrongly suppress; the corrected
    safe_max (65535) correctly lets this fire.
    """
    return mkfunc(
        ops=[
            op(0, "INT_LESS", out="v_cmp1", ins=[vn("v_count"), const(65537)]),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp1")]),
            op(2, "INT_LESS", out="v_cmp2", ins=[vn("v_height"), const(65537)]),
            op(3, "CBRANCH", ins=[vn("v_target2"), vn("v_cmp2")]),
            op(4, "INT_MULT", out="v_prod", ins=[vn("v_count", 4), vn("v_height", 4)]),
            op(5, "INT_SEXT", out="v_size", ins=[vn("v_prod", 4)]),
            op(6, "CALL", out="v_buf", addr="1000"),
            op(7, "COPY", out="v_ret", ins=[const(0)]),
        ],
        blocks=[
            blk(0, [], [3, 1], [0, 1], start="00001000"),
            blk(1, [0], [3, 2], [2, 3]),
            blk(2, [1], [], [4, 5, 6]),
            blk(3, [0, 1], [], [7]),
        ],
        calls=_calls([(6, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN, HEIGHT_VN],
    )


class TestSafeMaxBoundary:
    """Regression tests for bugs 8.5a/8.5b/8.5c: safe_max off-by-one."""

    def test_mult_boundary_wrap_detected(self):
        """n*512 guard allowing n=0x800000 (old safe_max wraps to 0)."""
        f = _malloc_mult_guarded(const_factor=512, guard_const=0x800001)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["arith_kind"] == "INT_MULT"

    def test_add_boundary_min_trigger(self):
        """n+c min_trigger includes exact-zero boundary (was off by one)."""
        from binprobe.pcode.solving.int_overflow_prove import _min_trigger

        c = 1024
        val = _min_trigger("INT_ADD", c, 32)
        boundary = (1 << 32) - c
        assert val == boundary
        assert (boundary + c) % (1 << 32) == 0

    def test_both_var_one_guard_not_suppressed(self):
        """Both-variable mult with guard on only one operand. Must fire."""
        f = _malloc_both_var_one_guard(guard_a=True)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["const_factor"] is None

    def test_mult_safe_suppressed(self):
        """n*512 with guard n<0x800000 (max n=0x7FFFFF). Truly safe."""
        f = _malloc_mult_guarded(const_factor=512, guard_const=0x800000)
        cands = check_int_overflow(f)
        assert cands == []

    def test_add_safe_min_trigger(self):
        """n+c: values below min_trigger don't wrap."""
        from binprobe.pcode.solving.int_overflow_prove import _min_trigger

        c = 1024
        safe_n = _min_trigger("INT_ADD", c, 32) - 1
        assert (safe_n + c) % (1 << 32) != 0
        assert (safe_n + c) < (1 << 32)

    def test_both_var_both_guarded_suppressed(self):
        """Both-variable mult with guards on BOTH operands. Suppress."""
        f = _malloc_both_var_both_guard()
        cands = check_int_overflow(f)
        assert cands == []

    def test_both_var_sqrt_boundary_fires(self):
        """Both-variable mult guarded at sqrt(2^32)+1: wraps at boundary.

        Guard allows up to 65536; 65536*65536 = 2^32 = 0 (wrap).
        Old safe_max (65536) wrongly suppressed; fixed safe_max (65535) fires.
        """
        f = _malloc_both_var_sqrt_boundary_guard()
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["const_factor"] is None
        assert cands[0]["guard_type"] == "int_overflow"


class TestHighBitConstantSubtraction:
    """Bug 8.1d: high-bit INT_ADD constants are subtraction, not overflow."""

    def test_true_addition_small_const_detected(self):
        f = malloc_add_func(4)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["arith_kind"] == "INT_ADD"
        assert cands[0]["const_factor"] == 4

    def test_true_addition_larger_const_detected(self):
        f = malloc_add_func(16)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["arith_kind"] == "INT_ADD"
        assert cands[0]["const_factor"] == 16

    def test_subtraction_via_high_bit_not_flagged(self):
        f = malloc_add_func(0xFFFFFFFC)
        cands = check_int_overflow(f)
        assert cands == []

    def test_subtraction_via_high_bit_larger_not_flagged(self):
        f = malloc_add_func(0xFFFFFFF0)
        cands = check_int_overflow(f)
        assert cands == []

    def test_boundary_just_below_high_bit_still_detected(self):
        f = malloc_add_func(0x7FFFFFFF)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["arith_kind"] == "INT_ADD"
        assert cands[0]["const_factor"] == 0x7FFFFFFF


class TestShiftBounds:
    """Bug 8.6c: large shift count must not hang or misfire."""

    def test_shift_by_4_detected(self):
        f = shift_func(4)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["arith_kind"] == "INT_MULT"

    def test_shift_by_1_detected(self):
        f = shift_func(1)
        cands = check_int_overflow(f)
        assert len(cands) == 1

    def test_shift_eq_width_skipped(self):
        f = shift_func(32)
        cands = check_int_overflow(f)
        assert cands == []

    def test_shift_gt_width_skipped(self):
        f = shift_func(64)
        cands = check_int_overflow(f)
        assert cands == []

    def test_huge_shift_no_hang(self):
        f = shift_func(0x80000000)
        cands = check_int_overflow(f)
        assert cands == []
