"""Unit tests for classify_chain_liveness and dominance-aware liveness."""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.ir.cfg import Dominators
from binprobe.pcode.solving.chain_liveness import (
    ChainResult,
    check_chain_liveness,
    classify_chain_liveness,
)


def _stack_vn(name, offset=-128):
    return {
        "vn": name,
        "highvar": name,
        "size": 4,
        "type": "char *",
        "storage": {
            "kind": "register",
            "description": "sp:4",
            "register": "sp",
            "stack_offset": offset,
        },
    }


def _make_func(ops_list, calls_list, varnodes=None):
    return mkfunc(ops=ops_list, calls=_calls(calls_list), varnodes=varnodes or [])


class TestClassifyChainLiveness:
    """classify_chain_liveness distinguishes proven/trivial/conservative/dead."""

    def test_no_writes_is_trivial(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        res = classify_chain_liveness(f, 0, 1, "vbuf", 128)
        assert res is ChainResult.TRIVIAL
        assert res.live is True

    def test_full_memset_is_dead(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vbuf"), const(0), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        res = classify_chain_liveness(f, 0, 2, "vbuf", 128)
        assert res is ChainResult.DEAD
        assert res.live is False

    def test_partial_store_is_proven_live(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "STORE", ins=[const(0), vn("vbuf"), const(0x2F, 1)]),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        res = classify_chain_liveness(f, 0, 2, "vbuf", 128)
        assert res is ChainResult.PROVEN_LIVE
        assert res.live is True

    def test_wrapper_matches_classify_live(self):
        """check_chain_liveness bool == classify(...).live for all cases."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vbuf"), const(0), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) == (
            classify_chain_liveness(f, 0, 2, "vbuf", 128).live
        )


class TestDominanceFiltering:
    """Bug 8.4b: conditional writes must not kill taint chains."""

    def _conditional_memset_func(self):
        """4-block CFG: sprintf → CBRANCH → conditional memset → system.

        Block 0 (entry): seq 0 sprintf, seq 1 CBRANCH → true=1, false=2
        Block 1 (cond):  seq 2 memset                 → fallthrough to 2
        Block 2 (merge): seq 3 system

        Block 1 does NOT dominate block 2 (reachable via 0→2 directly).
        """
        return mkfunc(
            ops=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CBRANCH", ins=[vn("vcond"), const(1)]),
                op(2, "CALL", addr="3000"),
                op(3, "CALL", addr="2000"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1]),
                blk(1, [0], [2], [2]),
                blk(2, [0, 1], [], [3]),
            ],
            calls=_calls(
                [
                    (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                    (2, "memset", [vn("vbuf"), const(0), const(128)]),
                    (3, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf")],
        )

    def test_conditional_memset_does_not_kill(self):
        """Memset on conditional branch must not kill chain when dom passed."""
        f = self._conditional_memset_func()
        dom = Dominators(f)
        assert check_chain_liveness(f, 0, 3, "vbuf", 128, dom=dom) is True

    def test_dominating_memset_still_kills(self):
        """Memset in entry block (dominates sink) still kills chain."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            blocks=[
                blk(0, [], [], [0, 1, 2]),
            ],
            calls=_calls(
                [
                    (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                    (1, "memset", [vn("vbuf"), const(0), const(128)]),
                    (2, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf")],
        )
        dom = Dominators(f)
        assert check_chain_liveness(f, 0, 2, "vbuf", 128, dom=dom) is False

    def test_no_dom_falls_back_to_seq_range(self):
        """Without dom, conditional memset still kills (old behavior)."""
        f = self._conditional_memset_func()
        assert check_chain_liveness(f, 0, 3, "vbuf", 128) is False
