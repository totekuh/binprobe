"""Tests for struct-size awareness in store-extent checker.

When writes through a parameter fall within a known struct's total size,
the finding is suppressed — it's a field access, not an overflow.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.struct_map import StructMap
from binprobe.pcode.solving.store_extent import check_store_extent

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


def _make_struct_map(structs):
    """Build a StructMap from a plain dict."""
    return StructMap(structs)


def _guarded_write_fixture(guard_const, offsets_and_sizes):
    """Function with guard on param_2 and writes through param_1 at given offsets.

    offsets_and_sizes: list of (offset, size) tuples for STORE ops.
    """
    ops_list = [
        op(0, "INT_LESS", out="v_cmp", ins=[vn("v_buflen"), const(guard_const)], addr="1000"),
        op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")], addr="1004"),
    ]
    write_ops = []
    for i, (off, sz) in enumerate(offsets_and_sizes):
        seq = 2 + i
        if off == 0:
            dest = vn("v_buf")
        else:
            ops_list.append(
                op(
                    seq,
                    "PTRADD",
                    out=f"v_ptr{i}",
                    ins=[vn("v_buf"), const(off), const(1)],
                    addr=hex(0x1008 + i * 4),
                )
            )
            dest = vn(f"v_ptr{i}")
            seq += 1
            write_ops.append(seq)
            ops_list.append(
                op(
                    seq,
                    "STORE",
                    ins=[vn("v_space"), dest, {"const": 0, "size": sz}],
                    addr=hex(0x2000 + i * 4),
                )
            )
            continue
        write_ops.append(seq)
        ops_list.append(
            op(
                seq,
                "STORE",
                ins=[vn("v_space"), dest, {"const": 0, "size": sz}],
                addr=hex(0x2000 + i * 4),
            )
        )
    ret_seq = len(ops_list)
    ops_list.append(op(ret_seq, "COPY", out="v_ret", ins=[const(0)], addr="3000"))

    all_write_seqs = list(range(2, ret_seq))
    return mkfunc(
        ops=ops_list,
        blocks=[
            blk(0, [], [1, 2], [0, 1]),
            blk(1, [0], [], all_write_seqs),
            blk(2, [0], [], [ret_seq]),
        ],
        varnodes=[BUF_VN, BUFLEN_VN],
    )


def _memcpy_fixture(guard_const, writes):
    """Function with guard on param_2, memcpy writes through param_1.

    writes: list of (offset, copy_len) tuples.
    """
    ops_list = [
        op(0, "INT_LESS", out="v_cmp", ins=[vn("v_buflen"), const(guard_const)], addr="1000"),
        op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")], addr="1004"),
    ]
    call_defs = []
    seq = 2
    for i, (off, copy_len) in enumerate(writes):
        if off > 0:
            ops_list.append(
                op(
                    seq,
                    "PTRADD",
                    out=f"v_ptr{i}",
                    ins=[vn("v_buf"), const(off), const(1)],
                    addr=hex(0x1008 + i * 8),
                )
            )
            dest_vn = vn(f"v_ptr{i}")
            seq += 1
        else:
            dest_vn = vn("v_buf")
        ops_list.append(op(seq, "CALL", addr=hex(0x2000 + i * 8)))
        call_defs.append((seq, "memcpy", [dest_vn, vn("v_src"), const(copy_len, 8)]))
        seq += 1

    ret_seq = seq
    ops_list.append(op(ret_seq, "COPY", out="v_ret", ins=[const(0)], addr="3000"))

    all_write_seqs = list(range(2, ret_seq))
    return mkfunc(
        ops=ops_list,
        blocks=[
            blk(0, [], [1, 2], [0, 1]),
            blk(1, [0], [], all_write_seqs),
            blk(2, [0], [], [ret_seq]),
        ],
        calls=_calls(call_defs),
        varnodes=[BUF_VN, BUFLEN_VN],
    )


class TestStructSizeSuppression:
    def test_writes_within_struct_suppressed(self):
        """Writes at 3+ offsets matching a 26KB struct → suppressed."""
        smap = _make_struct_map(
            {
                "ieee80211_node": {
                    "size": 0x6800,
                    "fields": [
                        {"offset": 0x0, "name": "ni_flags", "size": 4},
                        {"offset": 0x100, "name": "ni_essid", "size": 32},
                        {"offset": 0x200, "name": "ni_rates", "size": 16},
                        {"offset": 0x6400, "name": "ni_stats", "size": 64},
                    ],
                }
            }
        )
        f = _memcpy_fixture(8, [(0, 4), (0x100, 6), (0x200, 4)])
        cands_no_smap = check_store_extent(f)
        assert len(cands_no_smap) == 1, "without struct_map, should fire"

        cands_with_smap = check_store_extent(f, struct_map=smap)
        assert len(cands_with_smap) == 0, "writes within struct bounds, suppress"

    def test_writes_beyond_struct_still_fires(self):
        """Writes exceed struct size → still reported."""
        smap = _make_struct_map(
            {
                "small_struct": {
                    "size": 16,
                    "fields": [
                        {"offset": 0, "name": "a", "size": 4},
                        {"offset": 4, "name": "b", "size": 4},
                    ],
                }
            }
        )
        f = _memcpy_fixture(16, [(0, 16), (16, 6)])
        cands = check_store_extent(f, struct_map=smap)
        assert len(cands) == 1, "extent 22 > struct size 16, should fire"

    def test_no_struct_map_unchanged(self):
        """No struct_map → original behavior, findings fire as before."""
        f = _memcpy_fixture(16, [(0, 16), (16, 6)])
        cands = check_store_extent(f, struct_map=None)
        assert len(cands) == 1

    def test_struct_map_no_match_unchanged(self):
        """struct_map exists but no type matches offsets → fires."""
        smap = _make_struct_map(
            {
                "other_struct": {
                    "size": 1024,
                    "fields": [
                        {"offset": 500, "name": "x", "size": 4},
                        {"offset": 600, "name": "y", "size": 4},
                        {"offset": 700, "name": "z", "size": 4},
                    ],
                }
            }
        )
        f = _memcpy_fixture(16, [(0, 16), (16, 6)])
        cands = check_store_extent(f, struct_map=smap)
        assert len(cands) == 1

    def test_too_few_offsets_for_inference(self):
        """Only 1-2 write offsets: infer_type needs MIN_MATCH_COUNT=3."""
        smap = _make_struct_map(
            {
                "big_struct": {
                    "size": 0x10000,
                    "fields": [
                        {"offset": 0, "name": "a", "size": 4},
                        {"offset": 16, "name": "b", "size": 4},
                    ],
                }
            }
        )
        f = _memcpy_fixture(16, [(0, 16), (16, 6)])
        cands = check_store_extent(f, struct_map=smap)
        assert len(cands) == 1, "too few offsets for type inference"

    def test_many_field_accesses_suppressed(self):
        """Many offset hits matching a large struct → suppressed."""
        smap = _make_struct_map(
            {
                "ieee80211_node": {
                    "size": 0x6800,
                    "fields": [
                        {"offset": 0, "name": "f0", "size": 4},
                        {"offset": 0x10, "name": "f1", "size": 8},
                        {"offset": 0x20, "name": "f2", "size": 4},
                        {"offset": 0x100, "name": "f3", "size": 32},
                        {"offset": 0x200, "name": "f4", "size": 16},
                    ],
                }
            }
        )
        f = _memcpy_fixture(8, [(0, 4), (0x10, 8), (0x20, 4), (0x100, 32)])
        cands = check_store_extent(f, struct_map=smap)
        assert len(cands) == 0, "all writes within 26KB struct"
