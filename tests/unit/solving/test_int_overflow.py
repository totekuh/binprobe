"""Integration tests for the integer overflow checker (CWE-190).

Tests the full check_int_overflow() pipeline. Building-block tests
(trace, extract, prove, find) are in test_int_overflow_parts.py.
"""

from _int_overflow_fixtures import (
    COUNT_VN,
    HEIGHT_VN,
    SRC_VN,
    kcalloc_func,
    kmalloc_mult_func,
    malloc_add_func,
    malloc_mult_func,
    shift_func,
)
from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.solving.int_overflow import check_int_overflow


def _malloc_both_var_func():
    """malloc(sext(height * stride)) — pixman shape, both variable 32-bit mult."""
    return mkfunc(
        ops=[
            op(0, "INT_MULT", out="v_prod", ins=[vn("v_count", 4), vn("v_height", 4)]),
            op(1, "INT_SEXT", out="v_size", ins=[vn("v_prod", 4)]),
            op(2, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1, 2], start="00001000")],
        calls=_calls([(2, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN, HEIGHT_VN],
    )


def _malloc_both_var_add_func():
    """malloc(count + src) — both variable addition, no guard."""
    return mkfunc(
        ops=[
            op(0, "INT_ADD", out="v_size", ins=[vn("v_count", 4), vn("v_src", 4)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN, SRC_VN],
    )


def _malloc_both_var_add_guarded_func():
    """malloc(count + src) with guards on BOTH operands preventing wrap.

    CFG: block 0 guards count < 0x1000 (true → block 2, false → block 1 exit),
    block 2 guards src < 0x1000 (true → block 4 alloc, false → block 3 exit).
    """
    return mkfunc(
        ops=[
            op(0, "INT_LESS", out="v_cmp1", ins=[vn("v_count"), const(0x1000)]),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp1")]),
            op(2, "INT_LESS", out="v_cmp2", ins=[vn("v_src"), const(0x1000)]),
            op(3, "CBRANCH", ins=[vn("v_target2"), vn("v_cmp2")]),
            op(4, "INT_ADD", out="v_size", ins=[vn("v_count", 4), vn("v_src", 4)]),
            op(5, "CALL", out="v_buf", addr="1000"),
            op(6, "COPY", out="v_ret1", ins=[const(0)]),
            op(7, "COPY", out="v_ret2", ins=[const(0)]),
        ],
        blocks=[
            blk(0, [], [1, 2], [0, 1], start="00001000"),
            blk(1, [0], [], [6]),
            blk(2, [0], [3, 4], [2, 3]),
            blk(3, [2], [], [7]),
            blk(4, [2], [], [4, 5]),
        ],
        calls=_calls([(5, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN, SRC_VN],
    )


class TestCheckIntOverflow:
    def test_malloc_mult_detected(self):
        f = malloc_mult_func()
        cands = check_int_overflow(f)
        assert len(cands) == 1
        c = cands[0]
        assert c["guard_type"] == "int_overflow"
        assert c["z3_status"] == "sat"
        assert c["arith_kind"] == "INT_MULT"
        assert c["const_factor"] == 16
        assert c["wrapped_size"] < 256

    def test_malloc_add_detected(self):
        f = malloc_add_func(1024)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["arith_kind"] == "INT_ADD"

    def test_kmalloc_mult_detected(self):
        f = kmalloc_mult_func()
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["sink"] == "kmalloc"

    def test_kcalloc_variable_count_detected(self):
        f = kcalloc_func(count_const=None, size_const=32)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["sink"] == "kcalloc"

    def test_shift_detected(self):
        f = shift_func(4)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["const_factor"] == 16

    def test_both_var_mult_detected(self):
        f = _malloc_both_var_func()
        cands = check_int_overflow(f)
        assert len(cands) == 1
        c = cands[0]
        assert c["guard_type"] == "int_overflow"
        assert c["const_factor"] is None
        assert c["wrapped_size"] < 256
        assert c["capacity_confidence"] == "medium"

    def test_both_var_add_detected(self):
        f = _malloc_both_var_add_func()
        cands = check_int_overflow(f)
        assert len(cands) == 1
        c = cands[0]
        assert c["guard_type"] == "int_overflow"
        assert c["z3_status"] == "sat"
        assert c["arith_kind"] == "INT_ADD"
        assert c["const_factor"] is None
        assert c["wrapped_size"] < 256
        assert c["capacity_confidence"] == "medium"

    def test_both_var_add_guarded_suppressed(self):
        f = _malloc_both_var_add_guarded_func()
        cands = check_int_overflow(f)
        assert len(cands) == 0

    def test_guarded_mult_suppressed(self):
        f = malloc_mult_func(const_factor=16, guard_const=1000)
        cands = check_int_overflow(f)
        assert len(cands) == 0

    def test_guard_check_timeout_suppressed(self):
        """Fix #2: when Z3 can't decide the guard (timeout/unknown), suppress.

        Conservative direction, matching _prove_wrap (drops on timeout). Only
        the guard-check Optimize (int_overflow.Optimize) is mocked; _prove_wrap
        uses its own import and still produces a real proof, so the ONLY reason
        there is no finding is the unknown->guarded treatment.
        """
        import unittest.mock as mock

        from z3 import unknown

        f = malloc_mult_func(const_factor=16, guard_const=1000)
        with mock.patch("binprobe.pcode.solving.int_overflow.Optimize") as MockOpt:
            MockOpt.return_value.check.return_value = unknown
            cands = check_int_overflow(f)
        assert cands == []

    def test_const_mult_no_finding(self):
        f = mkfunc(
            ops=[
                op(0, "INT_MULT", out="v_size", ins=[const(8), const(16)]),
                op(1, "CALL", out="v_buf", addr="1000"),
            ],
            blocks=[blk(0, [], [], [0, 1], start="00001000")],
            calls=_calls([(1, "malloc", [vn("v_size")])]),
        )
        assert check_int_overflow(f) == []

    def test_mult_by_one_no_finding(self):
        f = malloc_mult_func(const_factor=1)
        assert check_int_overflow(f) == []

    def test_no_alloc_no_finding(self):
        f = mkfunc(
            ops=[op(0, "INT_MULT", out="v_x", ins=[vn("v_count"), const(16)])],
            blocks=[blk(0, [], [], [0], start="00001000")],
            varnodes=[COUNT_VN],
        )
        assert check_int_overflow(f) == []

    def test_candidate_dict_keys(self):
        f = malloc_mult_func()
        cands = check_int_overflow(f)
        assert len(cands) == 1
        c = cands[0]
        required = {
            "function",
            "file",
            "func_addr_hex",
            "sink",
            "sink_addr",
            "guard_type",
            "z3_status",
            "z3_witness",
            "alloc_size",
            "alloc_hex",
            "guard_const",
            "guard_hex",
            "gap",
            "alloc_call",
            "alloc_line",
            "guard_line",
            "guard_check",
            "cmp_op",
            "signed",
            "inclusive",
            "width_bits",
            "capacity_source",
            "capacity_confidence",
            "arith_kind",
            "const_factor",
            "wrapped_size",
            "path_verified",
        }
        assert required.issubset(set(c.keys()))


class TestMultUnderAdd:
    def test_mult_under_add_fires(self):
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
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["arith_kind"] == "INT_MULT"
        assert cands[0]["const_factor"] == 16

    def test_mult_under_add_guarded(self):
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="v_cmp", ins=[vn("v_count"), const(0x1000)]),
                op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")]),
                op(2, "INT_MULT", out="v_prod", ins=[vn("v_count"), const(16)]),
                op(3, "INT_ADD", out="v_size", ins=[vn("v_src"), vn("v_prod")]),
                op(4, "CALL", out="v_buf", addr="1000"),
                op(5, "COPY", out="v_ret", ins=[const(0)]),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1], start="00001000"),
                blk(1, [0], [], [2, 3, 4]),
                blk(2, [0], [], [5]),
            ],
            calls=_calls([(4, "malloc", [vn("v_size")])]),
            varnodes=[COUNT_VN, SRC_VN],
        )
        cands = check_int_overflow(f)
        assert cands == []
