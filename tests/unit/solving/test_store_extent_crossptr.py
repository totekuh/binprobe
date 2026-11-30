"""Tests for dataflow-based guard relevance in store-extent.

With 3+ parameters, the checker verifies that the guarded parameter's
varnodes appear in the backward slice of at least one write destination.
If the guard is irrelevant (e.g. guard on input length, writes to output
struct at constant offsets), the guard is skipped.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.solving.param_guards import guard_reaches_writes as _guard_reaches_writes
from binprobe.pcode.solving.store_extent import (
    check_store_extent,
)

OUT_VN = {
    "vn": "v_out",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register"},
}
IN_VN = {
    "vn": "v_in",
    "highvar": "param_2",
    "storage": {"description": "RSI:8", "kind": "register"},
}
LEN_VN = {
    "vn": "v_len",
    "highvar": "param_3",
    "storage": {"description": "RDX:8", "kind": "register"},
}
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


class TestGuardReachesWrites:
    def test_guard_param_not_in_dest_slice(self):
        """Guard on param_3, writes through param_1 at constant offsets.
        param_3 varnodes never appear in dest slice -> False."""
        cache = {"v_out": {"v_out"}}

        def sliced(start):
            key = start if isinstance(start, str) else tuple(start)
            return cache.get(key, cache.get(start, set()))

        write_list = [(0, 4, 0, "store", "v_out"), (0x200, 4, 1, "store", "v_out")]
        assert not _guard_reaches_writes(sliced, {"v_len"}, write_list)

    def test_guard_param_in_dest_slice(self):
        """Guard on param_3, writes through param_1 + param_3 (variable index).
        param_3 varnodes appear in dest slice -> True."""
        cache = {"v_indexed": {"v_indexed", "v_out", "v_len"}}

        def sliced(start):
            key = start if isinstance(start, str) else tuple(start)
            return cache.get(key, cache.get(start, set()))

        write_list = [(0, 4, 0, "store", "v_indexed")]
        assert _guard_reaches_writes(sliced, {"v_len"}, write_list)

    def test_no_dest_vn(self):
        """Write with None dest_vn is skipped."""

        def sliced(_):
            return set()

        write_list = [(0, 4, 0, "store", None)]
        assert not _guard_reaches_writes(sliced, {"v_len"}, write_list)


class TestThreeParamSuppression:
    def test_raw_stores_to_different_param_suppressed(self):
        """3 params: guard on param_3 (len), raw STOREs through param_1 (out).
        Guard param not in write dest slice -> suppressed."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc", ins=[vn("v_len"), const(64)]),
                op(1, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="1004"),
                op(
                    2,
                    "STORE",
                    ins=[vn("v_sp"), vn("v_out"), {"const": 0xAA, "size": 4}],
                    addr="1008",
                ),
                op(
                    3,
                    "STORE",
                    ins=[vn("v_sp"), vn("v_out"), {"const": 0xBB, "size": 4}],
                    addr="100c",
                ),
                op(
                    4,
                    "STORE",
                    ins=[vn("v_sp"), vn("v_out"), {"const": 0xCC, "size": 4}],
                    addr="1010",
                ),
                op(5, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1], [0, 1]),
                blk(1, [0], [], [2, 3, 4, 5]),
            ],
            varnodes=[OUT_VN, IN_VN, LEN_VN],
        )
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_four_param_raw_stores_suppressed(self):
        """4 params: same pattern, still suppressed."""
        extra_vn = {
            "vn": "v_extra",
            "highvar": "param_4",
            "storage": {"description": "RCX:8", "kind": "register"},
        }
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc", ins=[vn("v_len"), const(64)]),
                op(1, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="1004"),
                op(
                    2,
                    "STORE",
                    ins=[vn("v_sp"), vn("v_out"), {"const": 0xAA, "size": 4}],
                    addr="1008",
                ),
                op(
                    3,
                    "STORE",
                    ins=[vn("v_sp"), vn("v_out"), {"const": 0xBB, "size": 4}],
                    addr="100c",
                ),
                op(4, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1], [0, 1]),
                blk(1, [0], [], [2, 3, 4]),
            ],
            varnodes=[OUT_VN, IN_VN, LEN_VN, extra_vn],
        )
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_two_param_not_gated(self):
        """2 params: dataflow check not applied, existing behavior preserved.
        Guard: INT_LESS(buflen, 16) → true=return, false=write path.
        Write: memcpy(buf, src, 32) on false edge (buflen >= 16).
        Extent 32 > guard_min 16 → overflow."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc", ins=[vn("v_buflen"), const(16)]),
                op(1, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="1004"),
                op(2, "CALL", addr="1010"),
                op(3, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1]),
                blk(1, [0], [], [2]),
                blk(2, [0], [], [3]),
            ],
            calls=_calls([(2, "memcpy", [vn("v_buf"), vn("v_src"), const(32, 8)])]),
            varnodes=[BUF_VN, BUFLEN_VN],
        )
        cands = check_store_extent(f)
        assert len(cands) == 1


class TestRatioFilter:
    def _three_param_memcpy(self, guard_const, copy_len, offset=0):
        """Helper: 3-param func, guard on param_3, memcpy through param_1."""
        return mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc", ins=[vn("v_len"), const(guard_const)]),
                op(1, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="1004"),
                op(2, "PTRADD", out="v_dst", ins=[vn("v_out"), const(offset), const(1)]),
                op(3, "CALL", addr="1010"),
                op(4, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1]),
                blk(1, [0], [], [2, 3]),
                blk(2, [0], [], [4]),
            ],
            calls=_calls([(3, "memcpy", [vn("v_dst"), vn("v_in"), const(copy_len, 8)])]),
            varnodes=[OUT_VN, IN_VN, LEN_VN],
        )

    def test_copy_sink_small_ratio_fires(self):
        """3 params, guard=16, extent=32. Ratio 2x < 16x threshold -> fires."""
        f = self._three_param_memcpy(guard_const=16, copy_len=32)
        cands = check_store_extent(f)
        assert len(cands) == 1

    def test_copy_sink_huge_ratio_suppressed(self):
        """3 params, guard=16, memcpy at offset 0x6000, extent=0x6080.
        Ratio ~1544x >> 16x -> suppressed."""
        f = self._three_param_memcpy(guard_const=16, copy_len=128, offset=0x6000)
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_copy_sink_at_threshold_fires(self):
        """3 params, guard=16, extent=256. Ratio exactly 16x -> fires
        (not strictly greater)."""
        f = self._three_param_memcpy(guard_const=16, copy_len=256)
        cands = check_store_extent(f)
        assert len(cands) == 1

    def test_two_param_copy_not_ratio_filtered(self):
        """2 params: ratio filter not applied regardless of ratio."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc", ins=[vn("v_buflen"), const(4)]),
                op(1, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="1004"),
                op(
                    2,
                    "PTRADD",
                    out="v_dst",
                    ins=[vn("v_buf"), const(0x6000), const(1)],
                ),
                op(3, "CALL", addr="1010"),
                op(4, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1]),
                blk(1, [0], [], [2, 3]),
                blk(2, [0], [], [4]),
            ],
            calls=_calls([(3, "memcpy", [vn("v_dst"), vn("v_src"), const(128, 8)])]),
            varnodes=[BUF_VN, BUFLEN_VN],
        )
        cands = check_store_extent(f)
        assert len(cands) == 1
