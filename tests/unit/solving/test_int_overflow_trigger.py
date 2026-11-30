"""Tests for min_trigger_value in integer overflow findings."""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.solving.int_overflow import check_int_overflow
from binprobe.pcode.solving.int_overflow_prove import _min_trigger

COUNT_VN = {
    "vn": "v_count",
    "highvar": "param_1",
    "size": 4,
    "storage": {"description": "a0:4", "kind": "register"},
}


def _malloc_mult_func(const_factor):
    """malloc(count * const_factor), no guard."""
    return mkfunc(
        ops=[
            op(0, "INT_MULT", out="v_size", ins=[vn("v_count"), const(const_factor)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN],
    )


def _malloc_add_func(const_addend):
    """malloc(count + const_addend), no guard."""
    return mkfunc(
        ops=[
            op(0, "INT_ADD", out="v_size", ins=[vn("v_count"), const(const_addend)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN],
    )


def _malloc_shift_func(shift_amount):
    """malloc(count << shift_amount), no guard."""
    return mkfunc(
        ops=[
            op(0, "INT_LEFT", out="v_size", ins=[vn("v_count"), const(shift_amount)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN],
    )


class TestMinTriggerArithmetic:
    """Test _min_trigger pure arithmetic calculations."""

    def test_mult_small_factor(self):
        # count * 8: wraps at ((2^32 - 1) / 8) + 1 = 0x20000000
        val = _min_trigger("INT_MULT", 8, 32)
        assert val == ((2**32 - 1) // 8) + 1
        assert val == 0x20000000

    def test_mult_large_factor(self):
        # count * 0x1000: wraps at ((2^32 - 1) / 0x1000) + 1 = 0x100000
        val = _min_trigger("INT_MULT", 0x1000, 32)
        assert val == ((2**32 - 1) // 0x1000) + 1
        assert val == 0x100000

    def test_mult_factor_2(self):
        val = _min_trigger("INT_MULT", 2, 32)
        assert val == 0x80000000

    def test_add(self):
        # count + 100: wraps at 2^32 - 100
        val = _min_trigger("INT_ADD", 100, 32)
        assert val == 2**32 - 100

    def test_16bit_width(self):
        val = _min_trigger("INT_MULT", 4, 16)
        assert val == ((2**16 - 1) // 4) + 1
        assert val == 0x4000


class TestMinTriggerInCandidates:
    """Test that check_int_overflow includes min_trigger_value."""

    def test_mult_small_factor_has_trigger(self):
        f = _malloc_mult_func(8)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert "min_trigger_value" in cands[0]
        assert cands[0]["min_trigger_value"] == 0x20000000

    def test_mult_large_factor_lower_trigger(self):
        f = _malloc_mult_func(0x1000)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert cands[0]["min_trigger_value"] == 0x100000
        # Large factor = much lower trigger value = more exploitable
        assert cands[0]["min_trigger_value"] < 0x200000

    def test_add_has_trigger(self):
        f = _malloc_add_func(0x100)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert "min_trigger_value" in cands[0]
        expected = 2**32 - 0x100
        assert cands[0]["min_trigger_value"] == expected

    def test_shift_has_trigger(self):
        # count << 4 is equivalent to count * 16
        f = _malloc_shift_func(4)
        cands = check_int_overflow(f)
        assert len(cands) == 1
        assert "min_trigger_value" in cands[0]
        assert cands[0]["min_trigger_value"] == ((2**32 - 1) // 16) + 1

    def test_both_variable_no_trigger(self):
        """Both-variable multiplication: no single min_trigger_value."""
        f = mkfunc(
            ops=[
                op(0, "INT_MULT", out="v_size", ins=[vn("v_count"), vn("v_other")]),
                op(1, "CALL", out="v_buf", addr="1000"),
            ],
            blocks=[blk(0, [], [], [0, 1], start="00001000")],
            calls=_calls([(1, "malloc", [vn("v_size")])]),
            varnodes=[
                COUNT_VN,
                {
                    "vn": "v_other",
                    "highvar": "param_2",
                    "size": 4,
                    "storage": {"description": "a1:4", "kind": "register"},
                },
            ],
        )
        cands = check_int_overflow(f)
        assert len(cands) == 1
        # Both-variable: no min_trigger_value since it depends on two vars
        assert "min_trigger_value" not in cands[0]

    def test_large_vs_small_factor_comparison(self):
        """Larger const factor means lower trigger, more exploitable."""
        f_small = _malloc_mult_func(4)
        f_large = _malloc_mult_func(0x10000)
        cands_small = check_int_overflow(f_small)
        cands_large = check_int_overflow(f_large)
        assert cands_small[0]["min_trigger_value"] > cands_large[0]["min_trigger_value"]
