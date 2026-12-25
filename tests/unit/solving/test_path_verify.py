"""Unit tests for path_verify.verify_path."""

from unittest.mock import MagicMock, patch

from z3 import sat as z3_sat
from z3 import unknown as z3_unknown
from z3 import unsat as z3_unsat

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

    def test_or_guard_unencodable_disjunct_keeps_candidate(self):
        """``len<=64 OR (vx!=vy)`` on the true edge, cap 64.

        The second disjunct has no length operand and cannot be encoded. The
        branch is taken whenever ``vx!=vy`` regardless of ``len``, so overflow
        is really feasible. Dropping the un-encodable disjunct would leave only
        ``len<=64`` (a tight guard) and flip the result to UNSAT, dropping a
        true positive. Polarity-aware encoding must instead leave the branch
        unconstrained → candidate kept (never False)."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vcA", ins=[vn("vn"), const(64)]),
                op(2, "INT_NOTEQUAL", out="vcB", ins=[vn("vx"), vn("vy")]),
                op(3, "BOOL_OR", out="vor", ins=[vn("vcA"), vn("vcB")]),
                op(4, "CBRANCH", ins=[vn("vt"), vn("vor")], addr="100c"),
                op(5, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2, 3, 4]),
                blk(1, [0], [], [5]),  # sink on true edge
                blk(2, [0], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (5, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        result = verify_path(f, self._sink(f), 64, 32)
        assert result is not False, "true positive must not be dropped"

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


def _guarded_func():
    """Helper: function with a guard allowing 128 into 64-byte buffer (SAT)."""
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


class TestZ3UnknownConservative:
    """Bug 8.3c: Z3 unknown must keep the candidate (conservative)."""

    def _sink(self, f):
        from binprobe.pcode.analysis.sinks import find_sinks

        return find_sinks(f)[0]

    def test_z3_unknown_keeps_candidate(self):
        """When Z3 returns unknown (timeout), candidate must NOT be dropped."""
        f = _guarded_func()
        sink = self._sink(f)

        with patch("binprobe.pcode.solving.path_verify.Optimize") as MockOpt:
            mock_opt = MagicMock()
            MockOpt.return_value = mock_opt
            mock_opt.check.return_value = z3_unknown
            result = verify_path(f, sink, 64, 32)

        assert result is True, "Z3 unknown must conservatively keep the candidate, not drop it"

    def test_z3_unsat_drops_candidate(self):
        """When Z3 returns unsat, candidate must be dropped."""
        f = _guarded_func()
        sink = self._sink(f)

        with patch("binprobe.pcode.solving.path_verify.Optimize") as MockOpt:
            mock_opt = MagicMock()
            MockOpt.return_value = mock_opt
            mock_opt.check.return_value = z3_unsat
            result = verify_path(f, sink, 64, 32)

        assert result is False, "Z3 unsat must drop the candidate"

    def test_z3_sat_keeps_candidate(self):
        """When Z3 returns sat, candidate must be kept."""
        f = _guarded_func()
        sink = self._sink(f)

        mock_len_val = MagicMock()
        mock_len_val.as_long.return_value = 200

        with patch("binprobe.pcode.solving.path_verify.Optimize") as MockOpt:
            mock_opt = MagicMock()
            MockOpt.return_value = mock_opt
            mock_opt.check.return_value = z3_sat
            mock_model = MagicMock()
            mock_model.__getitem__ = MagicMock(return_value=mock_len_val)
            mock_opt.model.return_value = mock_model
            result = verify_path(f, sink, 64, 32)

        assert result is True, "Z3 sat must keep the candidate"

    def test_real_z3_sat_overflow(self):
        """Real Z3 (no mock): guard allows 128 into 64 → SAT."""
        f = _guarded_func()
        assert verify_path(f, self._sink(f), 64, 32) is True

    def test_real_z3_unsat_tight(self):
        """Real Z3 (no mock): guard allows max 64 into 64 → UNSAT."""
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
