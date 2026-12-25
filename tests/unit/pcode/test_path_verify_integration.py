"""Integration tests: path_verify edge cases through the full detect_in_func pipeline.

Proves that findings survive when path_verify encounters non-binary branches,
same-target branches, or SliceTooLarge — the full pipeline does not silently
drop candidates from other checkers.
"""

from unittest.mock import patch

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.dataflow import SliceTooLarge
from binprobe.pcode.detector import detect_in_func


class TestPathVerifyEdgeCasesInPipeline:
    def test_finding_survives_non_binary_branch(self):
        """Guard mismatch survives when a CBRANCH has 3 successors."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc1", ins=[vn("vn"), const(128)]),
                op(2, "CBRANCH", ins=[vn("vt1"), vn("vc1")], addr="100c"),
                op(3, "INT_LESSEQUAL", out="vc2", ins=[vn("vn"), const(99)]),
                op(4, "CBRANCH", ins=[vn("vt2"), vn("vc2")], addr="1018"),
                op(5, "CALL", addr="1020"),
            ],
            blocks=[
                blk(0, [], [1, 2, 3], [0, 1, 2]),  # 3 successors
                blk(1, [0], [3, 2], [3, 4]),
                blk(2, [0, 1], [], [5]),
                blk(3, [0, 1], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (5, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cands = detect_in_func(f)
        assert len(cands) >= 1, "finding must survive non-binary branch in path_verify"

    def test_finding_survives_same_target_branch(self):
        """Guard mismatch survives when a CBRANCH has true==false target."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc1", ins=[vn("vn"), const(128)]),
                op(2, "CBRANCH", ins=[vn("vt1"), vn("vc1")], addr="100c"),
                op(3, "INT_LESSEQUAL", out="vc2", ins=[vn("vn"), const(99)]),
                op(4, "CBRANCH", ins=[vn("vt2"), vn("vc2")], addr="1018"),
                op(5, "CALL", addr="1020"),
            ],
            blocks=[
                blk(0, [], [1, 1], [0, 1, 2]),  # same target
                blk(1, [0], [3, 2], [3, 4]),
                blk(2, [1], [], [5]),
                blk(3, [1], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (5, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cands = detect_in_func(f)
        assert len(cands) >= 1, "finding must survive same-target branch in path_verify"

    def test_finding_survives_slice_too_large_in_path_verify(self):
        """Guard mismatch survives when path_verify hits SliceTooLarge."""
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
        with patch(
            "binprobe.pcode.solving.path_verify.backward_slice",
            side_effect=SliceTooLarge("test"),
        ):
            cands = detect_in_func(f)
        assert len(cands) >= 1, "finding must survive SliceTooLarge in path_verify"
        assert cands[0]["path_verified"] is False
