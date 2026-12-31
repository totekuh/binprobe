"""Tests for unguarded checker suppression: value_upper_bound + self-limiting sinks.

Split from test_pcode_detect.py for the 400-line rule.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.detector import detect_in_func


class TestUnguardedValueBound:
    """value_upper_bound suppression in the unguarded checker."""

    def _make(self, len_ops, cap, length_multiplier=1):
        """Build a function with no guard, specified length ops, and given cap."""
        all_ops = [op(0, "CALL", out="vp", addr="1000")]
        for o in len_ops:
            all_ops.append(o)
        sink_seq = len(all_ops)
        all_ops.append(op(sink_seq, "CALL", addr="2000"))
        sink_vn = vn("vlen", 4)
        if length_multiplier > 1:
            callee = "wmemcpy"
        else:
            callee = "memcpy"
        f = mkfunc(
            ops=all_ops,
            blocks=[blk(0, [], [], list(range(len(all_ops))))],
            calls=_calls(
                [
                    (0, "malloc", [const(cap)]),
                    (sink_seq, callee, [vn("vp"), vn("vsrc"), sink_vn]),
                ]
            ),
        )
        return detect_in_func(f)

    def test_zext_byte_suppresses_when_cap_ge_255(self):
        cands = self._make(
            [op(1, "INT_ZEXT", out="vlen", ins=[vn("vraw", 1)])],
            cap=256,
        )
        assert cands == []

    def test_zext_byte_fires_when_cap_lt_255(self):
        cands = self._make(
            [op(1, "INT_ZEXT", out="vlen", ins=[vn("vraw", 1)])],
            cap=200,
        )
        assert len(cands) == 1
        assert cands[0]["guard_type"] == "none"

    def test_and_mask_suppresses(self):
        cands = self._make(
            [op(1, "INT_AND", out="vlen", ins=[vn("vraw"), const(0xFF)])],
            cap=256,
        )
        assert cands == []

    def test_no_bound_still_fires(self):
        cands = self._make(
            [op(1, "LOAD", out="vlen", ins=[const(0), vn("vaddr")])],
            cap=256,
        )
        assert len(cands) == 1
        assert cands[0]["guard_type"] == "none"

    def test_no_capacity_fires(self):
        cands = self._make(
            [op(1, "INT_ZEXT", out="vlen", ins=[vn("vraw", 1)])],
            cap=0,
        )
        assert len(cands) == 1

    def test_product_sink_divides_capacity(self):
        cands = self._make(
            [op(1, "INT_ZEXT", out="vlen", ins=[vn("vraw", 1)])],
            cap=1024,
            length_multiplier=4,
        )
        assert cands == []

    def _make_sink(self, callee, cap=256):
        """Build a no-guard function with a specific sink callee."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            blocks=[blk(0, [], [], [0, 1])],
            calls=_calls(
                [
                    (0, "malloc", [const(cap)]),
                    (1, callee, [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        return detect_in_func(f)

    def test_snprintf_suppressed(self):
        assert self._make_sink("snprintf") == []

    def test_vsnprintf_suppressed(self):
        assert self._make_sink("vsnprintf") == []

    def test_memmove_still_fires(self):
        cands = self._make_sink("memmove")
        assert len(cands) == 1
        assert cands[0]["guard_type"] == "none"
