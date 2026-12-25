"""Crash/correctness-resistance tests for path_verify.verify_path.

Split from test_path_verify.py to keep each file under the 400-line limit.
"""

from unittest.mock import patch

from binprobe.pcode.analysis.dataflow import SliceTooLarge, backward_slice
from binprobe.pcode.solving.path_verify import verify_path

from .._pcode_builders import blk, const, mkfunc, op, vn
from .._pcode_builders import calls as _calls


class TestPathVerifyCrashResistance:
    """Tests for 8.9n, 8.9o, 8.9m — crash/correctness fixes."""

    def _sink(self, f):
        from binprobe.pcode.analysis.sinks import find_sinks

        return find_sinks(f)[0]

    def test_non_binary_branch_skipped(self):
        """CBRANCH with 3 successors must not crash (8.9n)."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), const(128)]),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1, 3], [0, 1, 2]),  # 3 successors
                blk(1, [0], [], [3]),
                blk(2, [0], [], []),
                blk(3, [0], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        result = verify_path(f, self._sink(f), 64, 32)
        assert result is None

    def test_same_target_branch_skipped(self):
        """CBRANCH where true==false block must not encode constraint (8.9o)."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), const(32)]),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [1, 1], [0, 1, 2]),  # both successors = block 1
                blk(1, [0], [], [3]),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        result = verify_path(f, self._sink(f), 64, 32)
        assert result is None

    def test_slice_too_large_on_length_returns_none(self):
        """SliceTooLarge on length slice returns None, not crash (8.9m)."""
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
        with patch(
            "binprobe.pcode.solving.path_verify.backward_slice",
            side_effect=SliceTooLarge("test"),
        ):
            result = verify_path(f, self._sink(f), 64, 32)
        assert result is None

    def test_slice_too_large_on_guard_skips_branch(self):
        """SliceTooLarge on guard slice skips branch, processes rest (8.9m)."""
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
        real_slice = backward_slice
        call_count = [0]

        def _slice_then_raise(func, vn_id, **kwargs):
            call_count[0] += 1
            if call_count[0] == 1:
                return real_slice(func, vn_id, **kwargs)
            raise SliceTooLarge("test")

        with patch(
            "binprobe.pcode.solving.path_verify.backward_slice",
            side_effect=_slice_then_raise,
        ):
            result = verify_path(f, self._sink(f), 64, 32)
        assert result is None

    def test_non_binary_branch_plus_real_guard_still_constrains(self):
        """Bad branch skipped, good guard on another CBRANCH still encodes."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc1", ins=[vn("vn"), const(128)]),
                op(2, "CBRANCH", ins=[vn("vt1"), vn("vc1")], addr="100c"),
                op(3, "INT_LESSEQUAL", out="vc2", ins=[vn("vn"), const(64)]),
                op(4, "CBRANCH", ins=[vn("vt2"), vn("vc2")], addr="1014"),
                op(5, "CALL", addr="1020"),
            ],
            blocks=[
                blk(0, [], [1, 2, 3], [0, 1, 2]),  # 3 successors — skipped
                blk(1, [0], [3, 2], [3, 4]),  # real binary branch, dominates 2
                blk(2, [1], [], [5]),  # sink — only pred is block 1
                blk(3, [0, 1], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (5, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        result = verify_path(f, self._sink(f), 64, 32)
        assert result is False

    def test_same_target_plus_real_guard_still_constrains(self):
        """No-op branch skipped, real guard still encodes correctly."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc1", ins=[vn("vn"), const(32)]),
                op(2, "CBRANCH", ins=[vn("vt1"), vn("vc1")], addr="100c"),
                op(3, "INT_LESSEQUAL", out="vc2", ins=[vn("vn"), const(64)]),
                op(4, "CBRANCH", ins=[vn("vt2"), vn("vc2")], addr="1014"),
                op(5, "CALL", addr="1020"),
            ],
            blocks=[
                blk(0, [], [1, 1], [0, 1, 2]),  # same target — skipped
                blk(1, [0], [3, 2], [3, 4]),  # real binary branch
                blk(2, [1], [], [5]),  # sink
                blk(3, [1], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (5, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        result = verify_path(f, self._sink(f), 64, 32)
        assert result is False
