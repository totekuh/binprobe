"""Unit tests for noreturn function modeling — positive, negative, edge cases."""

from binprobe.pcode.analysis.noreturn import NORETURN_FUNCTIONS, noreturn_blocks
from binprobe.pcode.ir.cfg import Dominators

from .._pcode_builders import blk, const, mkfunc, op, vn
from .._pcode_builders import calls as _calls

# -- Positive: should detect dead blocks --


class TestNoreturnPositive:
    def test_exit_detected(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000"), op(1, "CALL", addr="1010")],
            blocks=[blk(0, [], [], [0]), blk(1, [0], [], [1])],
            calls=_calls([(0, "malloc", [const(64)]), (1, "exit", [const(1)])]),
        )
        dead = noreturn_blocks(f)
        assert 1 in dead
        assert 0 not in dead

    def test_longjmp_detected(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            blocks=[blk(0, [], [], [0])],
            calls=_calls([(0, "longjmp", [vn("env"), const(1)])]),
        )
        assert 0 in noreturn_blocks(f)

    def test_assert_fail_detected(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            blocks=[blk(0, [], [], [0])],
            calls=_calls([(0, "__assert_fail", [vn("msg")])]),
        )
        assert 0 in noreturn_blocks(f)

    def test_stack_chk_fail_detected(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            blocks=[blk(0, [], [], [0])],
            calls=_calls([(0, "__stack_chk_fail", [])]),
        )
        assert 0 in noreturn_blocks(f)

    def test_multiple_noreturn_calls_in_same_block(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000"), op(1, "CALL", addr="1004")],
            blocks=[blk(0, [], [], [0, 1])],
            calls=_calls([(0, "abort", []), (1, "exit", [const(1)])]),
        )
        dead = noreturn_blocks(f)
        assert 0 in dead

    def test_all_noreturn_names_recognized(self):
        for name in NORETURN_FUNCTIONS:
            f = mkfunc(
                ops=[op(0, "CALL", addr="1000")],
                blocks=[blk(0, [], [], [0])],
                calls=_calls([(0, name, [const(0)])]),
            )
            assert 0 in noreturn_blocks(f), f"{name} not detected"

    def test_two_blocks_both_noreturn(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000"), op(1, "CALL", addr="1010")],
            blocks=[blk(0, [], [1], [0]), blk(1, [0], [], [1])],
            calls=_calls([(0, "exit", [const(1)]), (1, "abort", [])]),
        )
        dead = noreturn_blocks(f)
        assert 0 in dead
        assert 1 in dead

    def test_noreturn_plus_normal_call_still_dead(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000"), op(1, "CALL", addr="1004")],
            blocks=[blk(0, [], [], [0, 1])],
            calls=_calls([(0, "printf", [vn("fmt")]), (1, "exit", [const(1)])]),
        )
        dead = noreturn_blocks(f)
        assert 0 in dead


# -- Negative: should NOT mark as dead --


class TestNoreturnNegative:
    def test_empty_func(self):
        f = mkfunc()
        assert noreturn_blocks(f) == frozenset()

    def test_no_noreturn_calls(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "memcpy", [vn("vd"), vn("vs"), vn("vn")])]),
        )
        assert noreturn_blocks(f) == frozenset()

    def test_printf_not_noreturn(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            blocks=[blk(0, [], [], [0])],
            calls=_calls([(0, "printf", [vn("fmt")])]),
        )
        assert noreturn_blocks(f) == frozenset()

    def test_block_with_no_calls(self):
        f = mkfunc(
            ops=[op(0, "INT_ADD", out="v1", ins=[vn("v2"), const(1)])],
            blocks=[blk(0, [], [], [0])],
        )
        assert noreturn_blocks(f) == frozenset()

    def test_exit_handler_not_exit(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            blocks=[blk(0, [], [], [0])],
            calls=_calls([(0, "exit_handler", [const(0)])]),
        )
        assert noreturn_blocks(f) == frozenset()

    def test_similar_name_not_matched(self):
        for name in ["_exit_wrapper", "longjmp2", "my_abort", "exitcode"]:
            f = mkfunc(
                ops=[op(0, "CALL", addr="1000")],
                blocks=[blk(0, [], [], [0])],
                calls=_calls([(0, name, [const(0)])]),
            )
            assert noreturn_blocks(f) == frozenset(), f"{name} wrongly detected"

    def test_function_with_zero_blocks(self):
        f = mkfunc(ops=[], blocks=[], calls=[])
        assert noreturn_blocks(f) == frozenset()


# -- Integration: Dominators with dead_preds --


class TestDominatorsWithDeadPreds:
    def test_diamond_cfg_longjmp_arm(self):
        """Diamond CFG: Block 0 branches to Block 1 (longjmp) and Block 2 (guard).
        Block 3 merges from both. Without dead_preds, Block 2 does NOT dominate
        Block 3 (two live predecessors). With dead_preds={1}, Block 1's edges
        are pruned, so Block 2 dominates Block 3.
        """
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc", ins=[vn("vn"), const(256)]),
                op(1, "CBRANCH", ins=[vn("vt"), vn("vc")]),
                op(2, "CALL", addr="2000"),
                op(3, "CALL", addr="3000"),
                op(4, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1]),
                blk(1, [0], [3], [2]),
                blk(2, [0], [3], [3]),
                blk(3, [1, 2], [4], [4]),
                blk(4, [3], [], []),
            ],
            calls=_calls(
                [
                    (2, "longjmp", [vn("env"), const(1)]),
                    (3, "memcpy", [vn("vd"), vn("vs"), vn("vn")]),
                ]
            ),
        )
        dead = noreturn_blocks(f)
        assert dead == frozenset({1})

        dom_live = Dominators(f)
        assert dom_live.dominates(0, 3)
        assert not dom_live.dominates(2, 3)

        dom_dead = Dominators(f, dead_preds=dead)
        assert dom_dead.dominates(0, 3)
        assert dom_dead.dominates(2, 3)

    def test_dead_preds_empty_frozenset_no_effect(self):
        """Empty dead_preds should behave identically to no dead_preds."""
        f = mkfunc(
            ops=[
                op(0, "CBRANCH", ins=[vn("vt"), vn("vc")]),
                op(1, "CALL", addr="1000"),
                op(2, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0]),
                blk(1, [0], [], [1]),
                blk(2, [0], [], [2]),
            ],
            calls=_calls([(1, "printf", [vn("fmt")])]),
        )
        dom_none = Dominators(f)
        dom_empty = Dominators(f, dead_preds=frozenset())
        assert dom_none.dominates(0, 1) == dom_empty.dominates(0, 1)
        assert dom_none.dominates(0, 2) == dom_empty.dominates(0, 2)

    def test_exit_in_diamond_enables_guard_dominance(self):
        """Same as longjmp test but with exit(1). Verifies any noreturn
        function enables the same dominance change."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESS", out="vc", ins=[vn("vn"), const(64)]),
                op(1, "CBRANCH", ins=[vn("vt"), vn("vc")]),
                op(2, "CALL", addr="2000"),
                op(3, "CALL", addr="3000"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1]),
                blk(1, [0], [3], [2]),
                blk(2, [0], [3], [3]),
                blk(3, [1, 2], [], []),
            ],
            calls=_calls(
                [
                    (2, "exit", [const(1)]),
                    (3, "memcpy", [vn("vd"), vn("vs"), vn("vn")]),
                ]
            ),
        )
        dead = noreturn_blocks(f)
        assert dead == frozenset({1})

        dom = Dominators(f, dead_preds=dead)
        assert dom.dominates(2, 3)
