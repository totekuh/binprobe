"""Unit tests for path_verify.verify_path."""

from binprobe.pcode.solving.path_verify import verify_path

from .._pcode_builders import blk, const, mkfunc, op, vn
from .._pcode_builders import calls as _calls

PARAM1 = {
    "vn": "vbase",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
}


class TestVerifyPath:
    def _sink(self, f):
        from binprobe.pcode.analysis.sinks import find_sinks

        return find_sinks(f)[0]

    def test_no_guards_returns_none(self):
        """No dominating branches → trivially unguarded → None."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        assert verify_path(f, self._sink(f), 64, 32) is None

    def test_sat_wrong_bound(self):
        """Guard allows 128 bytes into 64-byte buffer → SAT."""
        f = mkfunc(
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
        assert verify_path(f, self._sink(f), 64, 32) is True

    def test_unsat_tight_guard(self):
        """Guard allows max 64 bytes into 64-byte buffer → UNSAT."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), const(64)]),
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
        assert verify_path(f, self._sink(f), 64, 32) is False

    def test_symbolic_bound_sat(self):
        """Guard with variable bound → SAT (symbolic bound is unconstrained)."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), vn("vbound")]),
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
        assert verify_path(f, self._sink(f), 64, 32) is True

    def test_equality_guard_nonzero(self):
        """INT_NOTEQUAL(len, 0) on true edge → len != 0, still SAT."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_NOTEQUAL", out="vc", ins=[vn("vn"), const(0)]),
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
        assert verify_path(f, self._sink(f), 64, 32) is True
