"""Unit tests for ceiling-guard handling in store-extent overflow detection.

Ceiling guards (e.g. ``n <= 128``) cap the buffer size from above.  The
minimize path in ``_prove_overflow`` yields 0 for these; the maximize
fallback recovers the ceiling value and detects overflows where the write
extent exceeds that ceiling.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.solving.store_extent import check_store_extent

# Two-param function: param_1 = buf (pointer), param_2 = buflen (size).
BUF_VN = {
    "vn": "v_buf",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register"},
}
BUFLEN_VN = {
    "vn": "v_buflen",
    "highvar": "param_2",
    "storage": {"description": "RSI:8", "kind": "register"},
}


def _ceiling_fixture(guard_const, write_extent):
    """Build a ceiling-guard pattern: INT_LESSEQUAL(buflen, guard_const).

    Guard: if (buflen <= guard_const) → write block.
    Write: memcpy(buf, src, write_extent) on the true edge.
    """
    return mkfunc(
        ops=[
            # Block 0: guard + branch
            op(
                0,
                "INT_LESSEQUAL",
                out="v_cmp",
                ins=[vn("v_buflen"), const(guard_const)],
                addr="1000",
            ),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")], addr="1004"),
            # Block 1 (true edge): writes — buflen <= guard_const
            op(2, "CALL", addr="1008"),
            # Block 2 (false edge): return 0 — buflen > guard_const
            op(3, "COPY", out="v_ret", ins=[const(0)], addr="100c"),
        ],
        blocks=[
            blk(0, [], [2, 1], [0, 1]),  # false→block 2, true→block 1
            blk(1, [0], [], [2]),  # writes (true edge)
            blk(2, [0], [], [3]),  # return (false edge)
        ],
        calls=_calls(
            [
                (2, "memcpy", [vn("v_buf"), vn("v_src"), const(write_extent, 8)]),
            ]
        ),
        varnodes=[BUF_VN, BUFLEN_VN],
    )


class TestCeilingGuard:
    """Ceiling guard (n <= K) detection via Z3 maximize fallback."""

    def test_overflow_detected(self):
        """n <= 128, memcpy 256 bytes: overflow gap = 128."""
        f = _ceiling_fixture(128, 256)
        cands = check_store_extent(f)
        assert len(cands) == 1
        c = cands[0]
        assert c["guard_type"] == "store_extent"
        assert c["z3_status"] == "sat"
        assert c["alloc_size"] == 128
        assert c["max_extent"] == 256
        assert c["gap"] == 128

    def test_no_overflow_when_write_fits(self):
        """n <= 256, memcpy 128 bytes: write fits within ceiling, no finding."""
        f = _ceiling_fixture(256, 128)
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_exact_fit_no_overflow(self):
        """n <= 128, memcpy 128 bytes: exact fit, no overflow."""
        f = _ceiling_fixture(128, 128)
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_candidate_shape(self):
        """Candidate from ceiling guard has the same required fields."""
        f = _ceiling_fixture(64, 256)
        cands = check_store_extent(f)
        assert len(cands) == 1
        c = cands[0]
        required = {
            "function",
            "alloc_size",
            "gap",
            "max_extent",
            "guard_type",
            "z3_status",
            "z3_witness",
            "capacity_source",
            "capacity_confidence",
        }
        assert required.issubset(c.keys()), f"Missing: {required - c.keys()}"
        assert c["alloc_size"] == 64
        assert c["gap"] == 192

    def test_small_gap_ceiling(self):
        """n <= 200, memcpy 256 bytes: overflow gap = 56."""
        f = _ceiling_fixture(200, 256)
        cands = check_store_extent(f)
        assert len(cands) == 1
        assert cands[0]["alloc_size"] == 200
        assert cands[0]["gap"] == 56
