"""Tests for cross-param guard detection in unguarded_stores."""

from binprobe.pcode.solving.unguarded_stores import check_unguarded_stores

from .._pcode_builders import (
    PARAM_BUF,
    PARAM_LEN,
    PARAM_SRC,
    blk,
    const,
    make_smap,
    mkfunc,
    op,
    vn,
)

_smap = make_smap


class TestPartialGuardSplitStores:
    """Fix 3: a guard dominating the overflow write need not dominate every
    split store block.  A guard that constrains only the variable (dangerous)
    write still guards the copy."""

    def test_guard_dominates_variable_write_only(self):
        """Guard bounds the variable store; a benign split store lives in an
        earlier block the guard does not dominate.

        Layout: block0 writes a benign field (offset 200) then flows to block1;
        block1 guards ``vlen < 32`` and branches to block2 (true), which holds
        the runtime-variable store plus a small const store.  The old
        ``all(write_blocks)`` rule failed because the guard block does not
        dominate block0, so the group fired unguarded (false positive).  The
        guard now registers against the overflow-relevant write only → no fire.
        """
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd0", ins=[vn("vbuf"), const(200)], addr="a1"),
                op(2, "STORE", ins=[const(433, 8), vn("vd0"), const(0, 8)], addr="a2"),
                op(3, "INT_LESS", out="vcmp", ins=[vn("vlen"), const(32)], addr="b0"),
                op(4, "CBRANCH", ins=[const(0x300, 8), vn("vcmp")], addr="b1"),
                op(5, "INT_ADD", out="vd1", ins=[vn("vbuf"), vn("vlen")], addr="c0"),
                op(6, "STORE", ins=[const(433, 8), vn("vd1"), const(0, 8)], addr="c1"),
                op(7, "INT_ADD", out="vd2", ins=[vn("vbuf"), const(4)], addr="c2"),
                op(8, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="c3"),
            ],
            blocks=[
                blk(0, [], [1], [0, 1, 2], start="a0"),
                blk(1, [0], [3, 2], [3, 4], start="b0"),
                blk(2, [1], [], [5, 6, 7, 8], start="c0"),
                blk(3, [1], [], [], start="d0"),
            ],
            varnodes=[PARAM_BUF, PARAM_SRC],
        )
        cands = check_unguarded_stores(f, struct_map=None)
        assert cands == [], "guard on the variable write must register despite split stores"


class TestParamGuardTagged:
    """Positive: sibling param guard exists, finding tagged param_guarded."""

    def test_basic_two_params(self):
        """(buf, buf_len) with CBRANCH on buf_len < 64 → param_guarded."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen_param"), const(64)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2], start="a0"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="a1"),
                blk(2, [0], [], [], start="a8"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        assert len(results) >= 1
        tagged = [c for c in results if c.get("param_guarded")]
        assert len(tagged) >= 1
        assert tagged[0]["capacity_confidence"] == "low"

    def test_three_params_guard_reaches_writes(self):
        """(buf, len, src) with CBRANCH on len — len flows to write dests."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen_param"), const(64)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2], start="a0"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="a1"),
                blk(2, [0], [], [], start="a8"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN, PARAM_SRC],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        tagged = [c for c in results if c.get("param_guarded")]
        assert len(tagged) >= 1


class TestParamGuardNotTagged:
    """Negative: no cross-param guard, finding fires normally."""

    def test_no_cbranch(self):
        """No CBRANCH at all → no param_guarded key."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
            ],
            blocks=[blk(0, [], [], [0, 1, 2, 3, 4, 5, 6], start="a0")],
            varnodes=[PARAM_BUF, PARAM_LEN, PARAM_SRC],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        for c in results:
            assert "param_guarded" not in c

    def test_guard_on_buf_param_not_sibling(self):
        """CBRANCH guards buf itself (not a sibling) → not tagged."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vbuf"), const(64)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2], start="a0"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="a1"),
                blk(2, [0], [], [], start="a8"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        for c in results:
            assert "param_guarded" not in c

    def test_stores_on_unconstrained_path_not_guarded(self):
        """CBRANCH touches length, stores on false (unconstrained) path.

        Bug 8.8d: branch ``len < 64`` dominates stores, condition slice
        intersects length_vns, but stores execute on the false path where
        ``len >= 64``. Must NOT suppress the finding.
        """
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen"), const(64)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                # true path (block 1): len < 64 — safe, no stores
                # false path (block 2): len >= 64 — stores here
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a3"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a4"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a5"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2], start="a0"),
                blk(1, [0], [], [], start="a8"),
                blk(2, [0], [], [3, 4, 5, 6, 7, 8], start="a3"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        assert len(results) >= 1, "finding must NOT be suppressed by false guard"

    def test_stores_on_constrained_path_guarded(self):
        """CBRANCH ``len < 32``, stores on true path, capacity 64.

        Z3 confirms max_len=31 on the true path, 31 <= 64 → guarded.
        """
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen"), const(32)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                # true path (block 1): len < 32 — stores here
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a3"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a4"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a5"),
                # false path (block 2): len >= 32 — no stores
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2], start="a0"),
                blk(1, [0], [], [3, 4, 5, 6, 7, 8], start="a3"),
                blk(2, [0], [], [], start="a8"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        assert len(results) == 0, "stores on constrained path must be guarded"

    def test_stores_on_both_sides_not_guarded(self):
        """CBRANCH dominates but neither successor exclusively dominates stores.

        Stores in block 3 reachable from both true and false paths.
        """
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen"), const(64)]),
                op(2, "CBRANCH", ins=[const(10), vn("vcmp")]),
                # block 1 (true): falls to block 3
                # block 2 (false): falls to block 3
                # block 3: stores (reachable from both)
                op(3, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(4, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a3"),
                op(5, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(6, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a4"),
                op(7, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a5"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2], start="a0"),
                blk(1, [0], [3], [], start="a8"),
                blk(2, [0], [3], [], start="a9"),
                blk(3, [1, 2], [], [3, 4, 5, 6, 7, 8], start="a3"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        assert len(results) >= 1, "finding must fire when stores on both paths"

    def test_non_dominating_branch(self):
        """CBRANCH after writes, doesn't dominate them → not tagged."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vlen_param")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 8)], addr="a3"),
                op(7, "INT_LESS", out="vcmp", ins=[vn("vlen_param"), const(64)]),
                op(8, "CBRANCH", ins=[const(10), vn("vcmp")]),
            ],
            blocks=[
                blk(0, [], [1], [0, 1, 2, 3, 4, 5, 6], start="a0"),
                blk(1, [0], [2, 3], [7, 8], start="a7"),
                blk(2, [1], [], [], start="a8"),
                blk(3, [1], [], [], start="a9"),
            ],
            varnodes=[PARAM_BUF, PARAM_LEN],
        )
        results = check_unguarded_stores(f, struct_map=_smap())
        for c in results:
            assert "param_guarded" not in c
