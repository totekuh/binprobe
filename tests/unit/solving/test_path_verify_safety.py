"""Safety tests for path_verify: Z3 timeout (8.9p) and capacity truncation (8.9q)."""

from binprobe.pcode.solving.path_verify import verify_path

from .._pcode_builders import blk, const, mkfunc, op, vn
from .._pcode_builders import calls as _calls


def _guarded_func():
    """Function with a guard branch dominating a memcpy sink."""
    return mkfunc(
        ops=[
            op(0, "CALL", out="vp", addr="1000"),
            op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), const(128)]),
            op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
            op(3, "CALL", addr="1010"),
        ],
        blocks=[
            blk(0, [], [2, 1], [0, 1, 2]),
            blk(1, [0], [], [3]),
            blk(2, [0], [], []),
        ],
        calls=_calls(
            [
                (0, "malloc", [const(64)]),
                (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
            ]
        ),
    )


def _sink(f):
    from binprobe.pcode.analysis.sinks import find_sinks

    return find_sinks(f)[0]


class TestCapacityTruncation:
    """8.9q: BitVecVal(capacity, width) truncates when capacity >= 2^width."""

    def test_capacity_exceeds_8bit_returns_none(self):
        """capacity=256, width=8 → None (can't encode, not vacuous True)."""
        f = _guarded_func()
        s = _sink(f)
        result = verify_path(f, s, capacity=256, width_bits=8)
        assert result is None

    def test_capacity_exceeds_32bit_returns_none(self):
        """capacity=0x100000000, width=32 → None."""
        f = _guarded_func()
        s = _sink(f)
        result = verify_path(f, s, capacity=0x100000000, width_bits=32)
        assert result is None

    def test_capacity_fits_8bit_not_none(self):
        """capacity=255, width=8 → normal SAT/UNSAT (not None)."""
        f = _guarded_func()
        s = _sink(f)
        result = verify_path(f, s, capacity=255, width_bits=8)
        assert result is not None

    def test_capacity_fits_32bit_not_none(self):
        """capacity=64, width=32 → normal SAT/UNSAT."""
        f = _guarded_func()
        s = _sink(f)
        result = verify_path(f, s, capacity=64, width_bits=32)
        assert result is not None

    def test_capacity_at_boundary_returns_none(self):
        """capacity exactly 2^width → None."""
        f = _guarded_func()
        s = _sink(f)
        assert verify_path(f, s, capacity=1 << 16, width_bits=16) is None

    def test_capacity_one_below_boundary_works(self):
        """capacity = 2^width - 1 → normal result."""
        f = _guarded_func()
        s = _sink(f)
        result = verify_path(f, s, capacity=(1 << 16) - 1, width_bits=16)
        assert result is not None


class TestZ3Timeout:
    """8.9p: Optimize() must have a timeout to prevent worker hang."""

    def test_timeout_set_on_optimize(self):
        """verify_path sets timeout on the Z3 Optimize instance."""
        import unittest.mock as mock

        with mock.patch("binprobe.pcode.solving.path_verify.Optimize") as MockOpt:
            inst = MockOpt.return_value
            inst.check.return_value = mock.MagicMock()
            inst.check.return_value.__eq__ = lambda s, o: o == "unknown"
            inst.check.return_value.__ne__ = lambda s, o: o != "unknown"

            f = _guarded_func()
            s = _sink(f)
            verify_path(f, s, capacity=64, width_bits=32)

            inst.set.assert_called_once_with("timeout", 10000)
