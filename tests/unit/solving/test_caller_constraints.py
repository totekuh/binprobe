"""Unit tests for caller_constraints FP filters."""

from unittest.mock import patch

from binprobe.pcode.solving.caller_constraints import (
    caller_suppresses_overflow,
    width_suppresses_overflow,
)

from .._pcode_builders import PARAM_BUF, blk, const, mkfunc, op, vn
from .._pcode_builders import calls as _calls

# Param varnodes used by the int-overflow operand-matching tests.
_COUNT_VN = {
    "vn": "v_count",
    "highvar": "param_1",
    "size": 4,
    "storage": {"description": "a0:4", "kind": "register"},
}
_FLAG_VN = {
    "vn": "v_flag",
    "highvar": "param_2",
    "size": 4,
    "storage": {"description": "a1:4", "kind": "register"},
}


def _int_overflow_func(flag_arg=False):
    """malloc/kmalloc(count * 16[, flag]) — count is the wrapping operand.

    When *flag_arg* is set, an unrelated param flag is passed as a second
    allocator arg (kmalloc(size, flags)); it must never drive suppression.
    """
    callee = "kmalloc" if flag_arg else "malloc"
    args = [vn("v_size")]
    varnodes = [_COUNT_VN]
    if flag_arg:
        args.append(vn("v_flag"))
        varnodes.append(_FLAG_VN)
    return mkfunc(
        ops=[
            op(0, "INT_MULT", out="v_size", ins=[vn("v_count"), const(16)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, callee, args)]),
        varnodes=varnodes,
    )


class _FakeSink:
    def __init__(self, length_vn=None):
        self.length_vn = length_vn


class TestWidthSuppression:
    def test_byte_width_large_cap_suppressed(self):
        """1-byte length varnode + capacity >= 255 -> suppressed."""
        f = mkfunc(
            ops=[op(0, "COPY", out="vlen", ins=[vn("vsrc")])],
            varnodes=[
                {"vn": "vlen", "highvar": "len", "size": 1},
                {"vn": "vsrc", "highvar": "src"},
            ],
        )
        cand = {"alloc_size": 512, "guard_type": "wrong_bound"}
        assert width_suppresses_overflow(f, cand, _FakeSink("vlen")) is True

    def test_byte_width_small_cap_not_suppressed(self):
        """1-byte length but capacity < 255 -> not suppressed."""
        f = mkfunc(
            ops=[op(0, "COPY", out="vlen", ins=[vn("vsrc")])],
            varnodes=[
                {"vn": "vlen", "highvar": "len", "size": 1},
                {"vn": "vsrc", "highvar": "src"},
            ],
        )
        cand = {"alloc_size": 64, "guard_type": "wrong_bound"}
        assert width_suppresses_overflow(f, cand, _FakeSink("vlen")) is False

    def test_dword_width_not_suppressed(self):
        """4-byte length varnode -> never suppressed by width."""
        f = mkfunc(
            ops=[op(0, "COPY", out="vlen", ins=[vn("vsrc")])],
            varnodes=[
                {"vn": "vlen", "highvar": "len", "size": 4},
                {"vn": "vsrc", "highvar": "src"},
            ],
        )
        cand = {"alloc_size": 512}
        assert width_suppresses_overflow(f, cand, _FakeSink("vlen")) is False

    def test_no_sink_not_suppressed(self):
        """No sink -> not suppressed."""
        f = mkfunc(ops=[], varnodes=[])
        assert width_suppresses_overflow(f, {}, None) is False


class TestCallerSuppressesCopy:
    def test_callers_below_cap_suppressed(self):
        """All callers pass length below capacity -> suppressed."""
        f = mkfunc(ops=[], varnodes=[PARAM_BUF])
        cand = {"alloc_size": 256, "guard_type": "wrong_bound"}
        sink = _FakeSink("vbuf")
        with patch(
            "binprobe.pcode.solving.caller_constraints.caller_arg_constants",
            return_value={32, 64, 128},
        ):
            assert caller_suppresses_overflow(f, cand, {"callgraph": {}}, sink) is True

    def test_callers_above_cap_not_suppressed(self):
        """Some caller passes length above capacity -> not suppressed."""
        f = mkfunc(ops=[], varnodes=[PARAM_BUF])
        cand = {"alloc_size": 64, "guard_type": "wrong_bound"}
        sink = _FakeSink("vbuf")
        with patch(
            "binprobe.pcode.solving.caller_constraints.caller_arg_constants",
            return_value={32, 128},
        ):
            assert caller_suppresses_overflow(f, cand, {"callgraph": {}}, sink) is False

    def test_no_caller_ctx_not_suppressed(self):
        """No caller context -> not suppressed."""
        f = mkfunc(ops=[], varnodes=[])
        assert caller_suppresses_overflow(f, {}, None, _FakeSink("vbuf")) is False

    def test_no_consts_not_suppressed(self):
        """caller_arg_constants returns None -> not suppressed."""
        f = mkfunc(ops=[], varnodes=[PARAM_BUF])
        cand = {"alloc_size": 256, "guard_type": "wrong_bound"}
        sink = _FakeSink("vbuf")
        with patch(
            "binprobe.pcode.solving.caller_constraints.caller_arg_constants",
            return_value=None,
        ):
            assert caller_suppresses_overflow(f, cand, {"callgraph": {}}, sink) is False


class TestCallerSuppressesIntOverflow:
    _CAND_ADDR = 0x1000  # addr_int("1000")

    def test_callers_below_min_trigger_suppressed(self):
        """Callers pass the WRAPPING operand (count) below min_trigger -> suppressed."""
        f = _int_overflow_func()
        cand = {
            "guard_type": "int_overflow",
            "sink": "malloc",
            "sink_addr": self._CAND_ADDR,
            "min_trigger_value": 1000,
        }
        with patch(
            "binprobe.pcode.solving.caller_constraints.caller_arg_constants",
            return_value={64, 128},
        ):
            assert caller_suppresses_overflow(f, cand, {"callgraph": {}}) is True

    def test_callers_above_min_trigger_not_suppressed(self):
        """Operand max >= min_trigger_value -> not suppressed."""
        f = _int_overflow_func()
        cand = {
            "guard_type": "int_overflow",
            "sink": "malloc",
            "sink_addr": self._CAND_ADDR,
            "min_trigger_value": 100,
        }
        with patch(
            "binprobe.pcode.solving.caller_constraints.caller_arg_constants",
            return_value={64, 200},
        ):
            assert caller_suppresses_overflow(f, cand, {"callgraph": {}}) is False

    def test_unrelated_small_flag_arg_does_not_suppress(self):
        """Regression (fix #1): an unrelated always-0 flag arg must NOT suppress.

        kmalloc(count*16, flags): callers always pass flags=0 (< min_trigger)
        but pass count large (> min_trigger). Only the wrapping operand
        (count) is relevant, so the real finding must survive.
        """
        f = _int_overflow_func(flag_arg=True)
        cand = {
            "guard_type": "int_overflow",
            "sink": "kmalloc",
            "sink_addr": self._CAND_ADDR,
            "min_trigger_value": 1000,
        }

        def fake_consts(_func, vn_id, _ctx, **_kw):
            return {"v_count": {5000}, "v_flag": {0}, "v_size": None}.get(vn_id)

        with patch(
            "binprobe.pcode.solving.caller_constraints.caller_arg_constants",
            side_effect=fake_consts,
        ):
            assert caller_suppresses_overflow(f, cand, {"callgraph": {}}) is False

    def test_flag_arg_suppressed_when_operand_small(self):
        """Same shape, but callers pass count small too -> genuinely suppressed."""
        f = _int_overflow_func(flag_arg=True)
        cand = {
            "guard_type": "int_overflow",
            "sink": "kmalloc",
            "sink_addr": self._CAND_ADDR,
            "min_trigger_value": 1000,
        }

        def fake_consts(_func, vn_id, _ctx, **_kw):
            return {"v_count": {8, 16}, "v_flag": {0}, "v_size": None}.get(vn_id)

        with patch(
            "binprobe.pcode.solving.caller_constraints.caller_arg_constants",
            side_effect=fake_consts,
        ):
            assert caller_suppresses_overflow(f, cand, {"callgraph": {}}) is True

    def test_no_min_trigger_not_suppressed(self):
        """No min_trigger_value on candidate -> not suppressed."""
        f = mkfunc(ops=[], varnodes=[])
        cand = {"guard_type": "int_overflow", "sink": "malloc"}
        assert caller_suppresses_overflow(f, cand, {"callgraph": {}}) is False
