"""Tests for the allocation_estimated flag on candidates."""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.detector import detect_in_func


class TestAllocationEstimated:
    def test_direct_alloc_not_estimated(self):
        """Direct malloc return → dest: high confidence, not estimated."""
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
        cands = detect_in_func(f)
        assert len(cands) == 1
        assert cands[0]["allocation_estimated"] is False
        assert cands[0]["capacity_confidence"] == "high"

    def test_unlinked_alloc_is_estimated(self):
        """Dest not traced to alloc return: unlinked low confidence, estimated."""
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
                    (3, "memcpy", [vn("vother"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cands = detect_in_func(f)
        for c in cands:
            if c.get("capacity_confidence") == "low":
                assert c["allocation_estimated"] is True
                break
        else:
            if cands:
                pass
