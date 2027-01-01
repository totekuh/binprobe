"""Unit tests for dispatch_variables and addr_int."""

import logging

from binprobe.pcode.solving.helpers import addr_int, dispatch_variables

from .._pcode_builders import const, mkfunc, op, vn


class TestDispatchVariables:
    def test_three_compares_is_dispatch(self):
        """Same variable equality-compared against 3+ distinct constants -> dispatch."""
        f = mkfunc(
            ops=[
                op(0, "INT_EQUAL", out="vc1", ins=[vn("vtag"), const(0x37)]),
                op(1, "INT_EQUAL", out="vc2", ins=[vn("vtag"), const(0x2E)]),
                op(2, "INT_NOTEQUAL", out="vc3", ins=[vn("vtag"), const(0x50)]),
            ],
            varnodes=[{"vn": "vtag", "highvar": "tag"}],
        )
        cmp_list = list(f.ops)
        dv = dispatch_variables(f, cmp_list)
        assert "vtag" in dv

    def test_two_compares_not_dispatch(self):
        """Only 2 distinct equality constants -> not dispatch."""
        f = mkfunc(
            ops=[
                op(0, "INT_EQUAL", out="vc1", ins=[vn("vlen"), const(64)]),
                op(1, "INT_EQUAL", out="vc2", ins=[vn("vlen"), const(128)]),
            ],
            varnodes=[{"vn": "vlen", "highvar": "len"}],
        )
        cmp_list = list(f.ops)
        dv = dispatch_variables(f, cmp_list)
        assert len(dv) == 0

    def test_ordering_compares_not_dispatch(self):
        """3+ distinct constants via ORDERING compares -> NOT dispatch.

        A size/capacity parameter accrues several bound checks (n < 1, n < 3,
        n < 4); those are range checks, not a switch. Misclassifying them as
        dispatch made the guard checker ignore the real size guard (the
        FUN_00012060 false positive).
        """
        f = mkfunc(
            ops=[
                op(0, "INT_SLESS", out="vc1", ins=[vn("vcap"), const(1)]),
                op(1, "INT_SLESS", out="vc2", ins=[vn("vcap"), const(3)]),
                op(2, "INT_SLESS", out="vc3", ins=[vn("vcap"), const(4)]),
            ],
            varnodes=[{"vn": "vcap", "highvar": "param_3"}],
        )
        dv = dispatch_variables(f, list(f.ops))
        assert "vcap" not in dv

    def test_dispatch_through_cast(self):
        """Variable through CAST still recognized as dispatch (equality)."""
        f = mkfunc(
            ops=[
                op(0, "CAST", out="vcast", ins=[vn("vtag")]),
                op(1, "INT_EQUAL", out="vc1", ins=[vn("vcast"), const(0x10)]),
                op(2, "INT_EQUAL", out="vc2", ins=[vn("vcast"), const(0x20)]),
                op(3, "INT_EQUAL", out="vc3", ins=[vn("vcast"), const(0x30)]),
            ],
            varnodes=[{"vn": "vtag", "highvar": "tag"}],
        )
        cmp_list = [o for o in f.ops if o.get("op") in ("INT_EQUAL", "INT_NOTEQUAL")]
        dv = dispatch_variables(f, cmp_list)
        assert "vtag" in dv

    def test_mixed_dispatch_and_guard(self):
        """One var is dispatch (3+ equality consts), another is not (1 const)."""
        f = mkfunc(
            ops=[
                op(0, "INT_EQUAL", out="vc1", ins=[vn("vtag"), const(0x10)]),
                op(1, "INT_EQUAL", out="vc2", ins=[vn("vtag"), const(0x20)]),
                op(2, "INT_EQUAL", out="vc3", ins=[vn("vtag"), const(0x30)]),
                op(3, "INT_EQUAL", out="vc4", ins=[vn("vlen"), const(256)]),
            ],
            varnodes=[
                {"vn": "vtag", "highvar": "tag"},
                {"vn": "vlen", "highvar": "len"},
            ],
        )
        cmp_list = list(f.ops)
        dv = dispatch_variables(f, cmp_list)
        assert "vtag" in dv
        assert "vlen" not in dv

    def test_constant_on_left_side(self):
        """Constant as first operand, variable as second (equality)."""
        f = mkfunc(
            ops=[
                op(0, "INT_EQUAL", out="vc1", ins=[const(0x10), vn("vtag")]),
                op(1, "INT_EQUAL", out="vc2", ins=[const(0x20), vn("vtag")]),
                op(2, "INT_EQUAL", out="vc3", ins=[const(0x30), vn("vtag")]),
            ],
            varnodes=[{"vn": "vtag", "highvar": "tag"}],
        )
        cmp_list = list(f.ops)
        dv = dispatch_variables(f, cmp_list)
        assert "vtag" in dv

    def test_empty_cmp_list(self):
        """No compares -> empty set."""
        f = mkfunc(ops=[], varnodes=[])
        assert dispatch_variables(f, []) == frozenset()


class TestAddrInt:
    def test_valid_hex(self):
        assert addr_int("1000") == 0x1000
        assert addr_int("ff") == 0xFF

    def test_bad_input_returns_zero_and_warns(self, caplog):
        with caplog.at_level(logging.WARNING, logger="binprobe.pcode.solving.helpers"):
            result = addr_int("not_hex!")
        assert result == 0
        assert any("malformed hex address" in r.message for r in caplog.records)

    def test_none_input_returns_zero_and_warns(self, caplog):
        with caplog.at_level(logging.WARNING, logger="binprobe.pcode.solving.helpers"):
            result = addr_int(None)
        assert result == 0
        assert any("malformed hex address" in r.message for r in caplog.records)
