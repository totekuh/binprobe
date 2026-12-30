"""Fix B: ``value_upper_bound`` bounds provably non-negative lengths.

A signed guard (``len <s cap``) looks bypassable when the length is modelled as
a free wide value that can be "negative" (a huge unsigned size_t). But a length
built from zero-extensions, a byte-assembled 16-bit field, or a buffer-offset
expression is provably non-negative, so no such bypass exists. These tests pin
the bound recursion and the end-to-end effect in ``check_guard_overflow``.
"""

from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.solving.bounds import length_operand_bound, value_upper_bound
from binprobe.pcode.solving.solver import check_guard_overflow

W = 32
SIGNED_MAX = (1 << (W - 1)) - 1


class TestValueUpperBound:
    def test_zext_byte(self):
        f = mkfunc(ops=[op(0, "INT_ZEXT", out="v", ins=[vn("b", size=1)])])
        assert value_upper_bound(f, "v", W) == 255

    def test_zext_halfword(self):
        f = mkfunc(ops=[op(0, "INT_ZEXT", out="v", ins=[vn("h", size=2)])])
        assert value_upper_bound(f, "v", W) == 0xFFFF

    def test_multiequal_of_zexts_takes_max(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ZEXT", out="a", ins=[vn("b1", size=1)]),
                op(1, "INT_ZEXT", out="c", ins=[vn("h", size=2)]),
                op(2, "MULTIEQUAL", out="v", ins=[vn("a"), vn("c")]),
            ]
        )
        assert value_upper_bound(f, "v", W) == 0xFFFF

    def test_byte_assembled_halfword_via_or_shift(self):
        # (zext(byte) << 8) | zext(byte)  -> a 16-bit value, <= 0xFFFF
        f = mkfunc(
            ops=[
                op(0, "INT_ZEXT", out="hi", ins=[vn("b1", size=1)]),
                op(1, "INT_LEFT", out="his", ins=[vn("hi"), const(8)]),
                op(2, "INT_ZEXT", out="lo", ins=[vn("b2", size=1)]),
                op(3, "INT_OR", out="v", ins=[vn("his"), vn("lo")]),
            ]
        )
        assert value_upper_bound(f, "v", W) == 0xFFFF

    def test_and_mask_bounds(self):
        f = mkfunc(ops=[op(0, "INT_AND", out="v", ins=[vn("x"), const(0xFF)])])
        assert value_upper_bound(f, "v", W) == 0xFF

    def test_ptradd_is_nonneg_signed_max(self):
        # A buffer-offset expression: non-negative, bounded by signed max.
        f = mkfunc(ops=[op(0, "PTRADD", out="v", ins=[vn("base"), vn("i"), const(1)])])
        assert value_upper_bound(f, "v", W) == SIGNED_MAX

    def test_cast_of_ptradd_is_nonneg(self):
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="p", ins=[vn("base"), vn("i"), const(1)]),
                op(1, "CAST", out="v", ins=[vn("p")]),
            ]
        )
        assert value_upper_bound(f, "v", W) == SIGNED_MAX

    def test_plain_load_is_unbounded(self):
        # A raw loaded value is not provably non-negative → None.
        f = mkfunc(ops=[op(0, "LOAD", out="v", ins=[const(0), vn("addr")])])
        assert value_upper_bound(f, "v", W) is None

    def test_leaf_param_is_unbounded(self):
        f = mkfunc(ops=[])
        assert value_upper_bound(f, "param_1", W) is None

    def test_length_operand_bound_none_when_full_range(self):
        # full-range (unbounded) operand → None (no tightening to apply).
        cmp_op = op(0, "INT_SLESS", out="c", ins=[vn("len"), vn("cap")])
        f = mkfunc(ops=[cmp_op])
        assert length_operand_bound(f, cmp_op, 0, W) is None


class TestSignedBypassSuppressed:
    def _func_signed_guard_on_zext(self, len_src_bytes):
        # len = zext(byte/half); guard: len <s cap  (signed). Sink on the safe
        # branch (len < cap). A free signed len would admit a huge "negative"
        # value; the zext bound forbids it.
        return mkfunc(
            ops=[
                op(0, "INT_ZEXT", out="len", ins=[vn("src", size=len_src_bytes)]),
                op(1, "INT_SLESS", out="c", ins=[vn("len"), const(0x400)]),
            ]
        )

    def test_zext_byte_signed_guard_is_tight_not_bypass(self):
        f = self._func_signed_guard_on_zext(1)
        lim = {(1, 0): True}
        r = check_guard_overflow(f, f.ops[1], 0, "c", True, 0x400, W, lim)
        # byte length max 255 < capacity 0x400 → tight, no finding (no bypass).
        assert r is None

    def test_genuinely_unbounded_length_still_detects(self):
        # No zext: len is a bare varnode (could be signed/negative). The signed
        # guard IS bypassable by a "negative" length → the bypass finding must
        # still fire (CVE-2017-14491 class preserved): a signed mismatch dict,
        # not suppressed to tight/None.
        f = mkfunc(ops=[op(0, "INT_SLESS", out="c", ins=[vn("len"), const(0x400)])])
        lim = {(0, 0): True}
        r = check_guard_overflow(f, f.ops[0], 0, "c", True, 0x40, W, lim)
        assert isinstance(r, dict) and r["signed"] is True
        assert r["max_len"] > 0x400
