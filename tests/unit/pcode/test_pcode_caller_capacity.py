"""Unit tests for interprocedural capacity via caller param tracing."""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.callers import (
    dest_param_index as _dest_param_index,
)
from binprobe.pcode.analysis.callers import (
    dest_param_offset as _dest_param_offset,
)
from binprobe.pcode.analysis.capacity import recover_capacity
from binprobe.pcode.analysis.sinks import find_sinks


class TestCallerParamCapacity:
    """Tests for interprocedural capacity via caller param tracing."""

    def _sink(self, f):
        return find_sinks(f)[0]

    def test_dest_param_index_param_1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[
                {
                    "vn": "vdest",
                    "highvar": "param_1",
                    "storage": {"kind": "register", "register": "RDI"},
                }
            ],
        )
        assert _dest_param_index(f, "vdest") == 0

    def test_dest_param_index_param_3(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[
                {
                    "vn": "vdest",
                    "highvar": "param_3",
                    "storage": {"kind": "register", "register": "RDX"},
                }
            ],
        )
        assert _dest_param_index(f, "vdest") == 2

    def test_dest_param_index_non_param(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        assert _dest_param_index(f, "vp") is None

    def test_dest_param_offset_with_ptradd(self):
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="voff", ins=[vn("vdest"), const(19)]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "memcpy", [vn("voff"), vn("vsrc"), vn("vn")])]),
            varnodes=[
                {
                    "vn": "vdest",
                    "highvar": "param_1",
                    "storage": {"kind": "register", "register": "RDI"},
                }
            ],
        )
        assert _dest_param_offset(f, "voff") == 19

    def test_no_caller_ctx_returns_none(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[
                {
                    "vn": "vdest",
                    "highvar": "param_1",
                    "storage": {"kind": "register", "register": "RDI"},
                }
            ],
        )
        cap, _, _, _ = recover_capacity(f, self._sink(f), caller_ctx=None)
        assert cap is None
