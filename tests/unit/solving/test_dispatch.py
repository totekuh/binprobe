"""Unit tests for dispatch_variables and addr_int."""

import logging

from binprobe.pcode.solving.helpers import addr_int, dispatch_variables

from .._pcode_builders import const, mkfunc, op, vn


class TestDispatchVariables:
    def test_three_compares_is_dispatch(self):
        """Same variable compared against 3+ distinct constants -> dispatch."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc1", ins=[vn("vtag"), const(0x37)]),
                op(1, "INT_LESS", out="vc2", ins=[vn("vtag"), const(0x2E)]),
                op(2, "INT_LESS", out="vc3", ins=[vn("vtag"), const(0x50)]),
            ],
            varnodes=[{"vn": "vtag", "highvar": "tag"}],
        )
        cmp_list = [o for o in f.ops if o.get("op") == "INT_LESS"]
        dv = dispatch_variables(f, cmp_list)
        assert "vtag" in dv

    def test_two_compares_not_dispatch(self):
        """Only 2 distinct constants -> not dispatch."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc1", ins=[vn("vlen"), const(64)]),
                op(1, "INT_LESS", out="vc2", ins=[vn("vlen"), const(128)]),
            ],
            varnodes=[{"vn": "vlen", "highvar": "len"}],
        )
        cmp_list = [o for o in f.ops if o.get("op") == "INT_LESS"]
        dv = dispatch_variables(f, cmp_list)
        assert len(dv) == 0

    def test_dispatch_through_cast(self):
        """Variable through CAST still recognized as dispatch."""
        f = mkfunc(
            ops=[
                op(0, "CAST", out="vcast", ins=[vn("vtag")]),
                op(1, "INT_LESS", out="vc1", ins=[vn("vcast"), const(0x10)]),
                op(2, "INT_LESS", out="vc2", ins=[vn("vcast"), const(0x20)]),
                op(3, "INT_LESS", out="vc3", ins=[vn("vcast"), const(0x30)]),
            ],
            varnodes=[{"vn": "vtag", "highvar": "tag"}],
        )
        cmp_list = [o for o in f.ops if o.get("op") == "INT_LESS"]
        dv = dispatch_variables(f, cmp_list)
        assert "vtag" in dv

    def test_mixed_dispatch_and_guard(self):
        """One var is dispatch (3+ consts), another is not (1 const)."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc1", ins=[vn("vtag"), const(0x10)]),
                op(1, "INT_LESS", out="vc2", ins=[vn("vtag"), const(0x20)]),
                op(2, "INT_LESS", out="vc3", ins=[vn("vtag"), const(0x30)]),
                op(3, "INT_LESS", out="vc4", ins=[vn("vlen"), const(256)]),
            ],
            varnodes=[
                {"vn": "vtag", "highvar": "tag"},
                {"vn": "vlen", "highvar": "len"},
            ],
        )
        cmp_list = [o for o in f.ops if o.get("op") == "INT_LESS"]
        dv = dispatch_variables(f, cmp_list)
        assert "vtag" in dv
        assert "vlen" not in dv

    def test_constant_on_left_side(self):
        """Constant as first operand, variable as second."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc1", ins=[const(0x10), vn("vtag")]),
                op(1, "INT_LESS", out="vc2", ins=[const(0x20), vn("vtag")]),
                op(2, "INT_LESS", out="vc3", ins=[const(0x30), vn("vtag")]),
            ],
            varnodes=[{"vn": "vtag", "highvar": "tag"}],
        )
        cmp_list = [o for o in f.ops if o.get("op") == "INT_LESS"]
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
