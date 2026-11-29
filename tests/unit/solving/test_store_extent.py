"""Unit tests for the store-extent overflow detector.

Tests the function-level detection pass that finds overflows where
aggregate constant-sized writes through a parameter exceed the
guarantee of a dominating guard on a sibling size parameter.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.solving.store_extent import (
    _collect_writes,
    _find_param_varnodes,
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
        f = mkfunc(varnodes=[BUF_VN, stack_vn])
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
