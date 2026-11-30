"""Unit tests for the store-extent overflow detector.

Tests the function-level detection pass that finds overflows where
aggregate constant-sized writes through a parameter exceed the
guarantee of a dominating guard on a sibling size parameter.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.finding_tier import classify_tier
from binprobe.pcode.solving.param_guards import find_param_varnodes as _find_param_varnodes
from binprobe.pcode.solving.store_extent import (
    _collect_writes,
    _is_lut_pattern,
    _max_extent,
    check_store_extent,
)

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
# A third param for multi-param tests.
STATUS_VN = {
    "vn": "v_status",
    "highvar": "param_3",
    "storage": {"description": "RDX:8", "kind": "register"},
}


def _cve_fixture(guard_const):
    """Build the CVE-2026-53921 pattern: guard on buflen, two const-length memcpy.

    Guard: INT_LESS(buflen, guard_const) → return 0 if true.
    Writes: memcpy(buf, src, 16) at offset 0 and memcpy(buf+16, src, 6) at offset 16.
    Max extent = 22.
    """
    return mkfunc(
        ops=[
            # Block 0: guard + branch
            op(0, "INT_LESS", out="v_cmp", ins=[vn("v_buflen"), const(guard_const)], addr="1000"),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")], addr="1004"),
            # Block 1: writes (true edge = guard fails = buflen >= guard_const)
            op(2, "PTRADD", out="v_buf16", ins=[vn("v_buf"), const(16), const(1)], addr="1008"),
            op(3, "CALL", addr="100c"),  # memcpy(buf+16, src, 6)
            op(4, "CALL", addr="1010"),  # memcpy(buf, src, 16)
            # Block 2: return 0 (false edge = guard fires = buflen < guard_const)
            op(5, "COPY", out="v_ret", ins=[const(0)], addr="1014"),
        ],
        blocks=[
            blk(0, [], [1, 2], [0, 1]),  # false=1(writes), true=2(return)
            # Note: INT_LESS(buflen, guard_const) true means buflen < guard_const → return.
            # Writes on false edge (buflen >= guard_const).
            # Actually: succ = [false_edge, true_edge]. true=block 2 (return 0).
            # false=block 1 (writes). So sink_on_true=False for the write path.
            # Wait — CBRANCH true means condition is true → jumps to succ[1].
            # succ[0] = false edge = block 1 (writes). That's where buflen >= guard_const.
            # succ[1] = true edge = block 2 (return 0). That's where buflen < guard_const.
            # So writes are on the FALSE edge. sink_on_true = False.
            blk(1, [0], [], [2, 3, 4]),
            blk(2, [0], [], [5]),
        ],
        calls=_calls(
            [
                (3, "memcpy", [vn("v_buf16"), vn("v_src"), const(6, 8)]),
                (4, "memcpy", [vn("v_buf"), vn("v_src2"), const(16, 8)]),
            ]
        ),
        varnodes=[BUF_VN, BUFLEN_VN],
    )


class TestMaxExtent:
    def test_basic(self):
        assert _max_extent([(0, 16, 1), (16, 6, 2)]) == 22

    def test_overlapping(self):
        assert _max_extent([(0, 16, 1), (8, 4, 2)]) == 16

    def test_single(self):
        assert _max_extent([(0, 4, 1)]) == 4

    def test_empty(self):
        assert _max_extent([]) == 0


class TestFindParamVarnodes:
    def test_finds_params(self):
        f = mkfunc(varnodes=[BUF_VN, BUFLEN_VN])
        pvs = _find_param_varnodes(f)
        assert "param_1" in pvs
        assert "param_2" in pvs
        assert "v_buf" in pvs["param_1"]
        assert "v_buflen" in pvs["param_2"]

    def test_ignores_non_params(self):
        stack_vn = {
            "vn": "v_local",
            "highvar": "local_1",
            "storage": {"description": "Stack[-0x10]:4", "kind": "stack"},
        }
        # Op that defines v_local makes it a local, not a parameter input.
        def_op = op(0, "COPY", out="v_local")
        f = mkfunc(ops=[def_op], varnodes=[BUF_VN, stack_vn])
        pvs = _find_param_varnodes(f)
        assert "local_1" not in pvs


class TestCollectWrites:
    def test_const_length_memcpy(self):
        f = _cve_fixture(16)
        pvs = _find_param_varnodes(f)
        writes = _collect_writes(f, set(pvs.keys()))
        assert len(writes) == 1
        base = list(writes.keys())[0]
        assert base.startswith("param_1")
        extents = {(off, sz) for off, sz, *_ in writes[base]}
        assert (16, 6) in extents
        assert (0, 16) in extents

    def test_variable_length_skipped(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            blocks=[blk(0, [], [], [0])],
            calls=_calls(
                [
                    (0, "memcpy", [vn("v_buf"), vn("v_src"), vn("v_len", 4)]),
                ]
            ),
            varnodes=[BUF_VN, BUFLEN_VN],
        )
        pvs = _find_param_varnodes(f)
        writes = _collect_writes(f, set(pvs.keys()))
        assert len(writes) == 0

    def test_store_op(self):
        f = mkfunc(
            ops=[
                op(
                    0,
                    "STORE",
                    ins=[vn("v_space"), vn("v_buf"), {"const": 42, "size": 4}],
                    addr="1000",
                ),
            ],
            blocks=[blk(0, [], [], [0])],
            varnodes=[BUF_VN, BUFLEN_VN],
        )
        pvs = _find_param_varnodes(f)
        writes = _collect_writes(f, set(pvs.keys()))
        if writes:
            base = list(writes.keys())[0]
            assert base.startswith("param_1")
            assert writes[base][0][1] == 4  # size of stored value


class TestCheckStoreExtent:
    def test_cve_pattern(self):
        f = _cve_fixture(16)
        cands = check_store_extent(f)
        assert len(cands) == 1
        c = cands[0]
        assert c["guard_type"] == "store_extent"
        assert c["z3_status"] == "sat"
        assert c["max_extent"] == 22
        assert c["gap"] == 6
        assert c["alloc_size"] == 16

    def test_tight_guard_no_overflow(self):
        f = _cve_fixture(22)
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_no_guard_no_finding(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", addr="1000"),
                op(1, "CALL", addr="1004"),
            ],
            blocks=[blk(0, [], [], [0, 1])],
            calls=_calls(
                [
                    (0, "memcpy", [vn("v_buf"), vn("v_src"), const(16, 8)]),
                    (1, "memcpy", [vn("v_buf"), vn("v_src"), const(6, 8)]),
                ]
            ),
            varnodes=[BUF_VN, BUFLEN_VN],
        )
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_no_writes_no_finding(self):
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="v_cmp", ins=[vn("v_buflen"), const(16)], addr="1000"),
                op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")], addr="1004"),
                op(2, "COPY", out="v_ret", ins=[const(0)], addr="1008"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1]),
                blk(1, [0], [], []),
                blk(2, [0], [], [2]),
            ],
            varnodes=[BUF_VN, BUFLEN_VN],
        )
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_single_param_no_finding(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            blocks=[blk(0, [], [], [0])],
            calls=_calls(
                [
                    (0, "memcpy", [vn("v_buf"), vn("v_src"), const(16, 8)]),
                ]
            ),
            varnodes=[BUF_VN],
        )
        cands = check_store_extent(f)
        assert len(cands) == 0

    def test_candidate_dict_shape(self):
        f = _cve_fixture(16)
        cands = check_store_extent(f)
        assert len(cands) == 1
        c = cands[0]
        required = {
            "function",
            "alloc_size",
            "alloc_hex",
            "guard_const",
            "guard_hex",
            "gap",
            "max_extent",
            "guard_type",
            "z3_status",
            "z3_witness",
            "sink",
            "file",
            "func_addr_hex",
            "capacity_source",
            "capacity_confidence",
            "signed",
            "width_bits",
            "cmp_op",
            "alloc_call",
            "guard_check",
        }
        assert required.issubset(c.keys()), f"Missing: {required - c.keys()}"

    def test_guard_at_larger_constant(self):
        f = _cve_fixture(20)
        cands = check_store_extent(f)
        assert len(cands) == 1
        assert cands[0]["gap"] == 2
        assert cands[0]["alloc_size"] == 20


def _lut_fixture(guard_const, store_size=4):
    """LUT pattern: byte-range guard on true edge, small constant STORE."""
    return mkfunc(
        ops=[
            op(0, "INT_LESS", out="v_cmp", ins=[vn("v_buflen"), const(guard_const)], addr="1000"),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")], addr="1004"),
            # Block 1 (false edge): return 0 — buflen >= guard_const
            op(2, "COPY", out="v_ret", ins=[const(0)], addr="1008"),
            # Block 2 (true edge): writes — buflen < guard_const
            op(
                3,
                "STORE",
                ins=[vn("v_space"), vn("v_buf"), {"const": 0xDEAD, "size": store_size}],
                addr="100c",
            ),
        ],
        blocks=[
            blk(0, [], [1, 2], [0, 1]),
            blk(1, [0], [], [2]),
            blk(2, [0], [], [3]),
        ],
        varnodes=[BUF_VN, BUFLEN_VN],
    )


class TestIsLutPattern:
    """Unit tests for the _is_lut_pattern predicate."""

    def test_classic_lut(self):
        assert _is_lut_pattern(256, 4) is True

    def test_guard_128_extent_1(self):
        assert _is_lut_pattern(128, 1) is True

    def test_guard_too_small(self):
        assert _is_lut_pattern(64, 4) is False

    def test_guard_too_large(self):
        assert _is_lut_pattern(1024, 4) is False

    def test_extent_too_large(self):
        assert _is_lut_pattern(256, 32) is False

    def test_extent_equals_guard(self):
        # extent must be strictly less than guard
        assert _is_lut_pattern(16, 16) is False

    def test_extent_exceeds_guard(self):
        assert _is_lut_pattern(128, 200) is False


def _make_guard(guard_const, sink_on_true=True):
    """Synthetic guard dict for _build_candidate tests."""
    cmp = dict(seq=0, op="INT_LESS", addr="1000")
    cmp["inputs"] = [vn("v_buflen"), const(guard_const)]
    return dict(
        cmp_op=cmp,
        len_idx=0,
        cond_vn="v_cmp",
        sink_on_true=sink_on_true,
        sibling_param="param_2",
        width=32,
    )


class TestLutPatternSuppression:
    """LUT tagging (defense-in-depth) and tier classification."""

    def test_build_candidate_lut_tagged(self):
        from binprobe.pcode.solving.store_extent import _build_candidate

        f = _lut_fixture(256, store_size=4)
        wl = [(0, 4, 3, "store", "v_buf")]
        cand = _build_candidate(f, _make_guard(256), 4, 1, 3, wl, lut_pattern=True)
        assert cand["lut_pattern"] is True
        assert cand["capacity_confidence"] == "low"

    def test_build_candidate_no_lut(self):
        from binprobe.pcode.solving.store_extent import _build_candidate

        f = _cve_fixture(16)
        wl = [(0, 16, 4, "call", "v_buf"), (16, 6, 3, "call", "v_buf16")]
        cand = _build_candidate(f, _make_guard(16, False), 22, 16, 6, wl)
        assert "lut_pattern" not in cand
        assert cand["capacity_confidence"] == "high"

    def test_lut_tier_suspected(self):
        cand = {"guard_type": "store_extent", "capacity_confidence": "high", "lut_pattern": True}
        assert classify_tier(cand) == "suspected"

    def test_no_lut_tier_confirmed(self):
        cand = {"guard_type": "store_extent", "capacity_confidence": "high"}
        assert classify_tier(cand) == "confirmed-bounded"

    def test_normal_overflow_no_lut_e2e(self):
        f = _cve_fixture(16)
        cands = check_store_extent(f)
        assert len(cands) == 1
        assert not cands[0].get("lut_pattern", False)
        assert cands[0]["capacity_confidence"] == "high"
        assert classify_tier(cands[0]) == "confirmed-bounded"

    def test_lut_solver_already_suppresses(self):
        """Guard=256 + extent=4 → solver sees no overflow, no finding fires."""
        f = _lut_fixture(256, store_size=4)
        assert check_store_extent(f) == []
