"""Tests for resolve_pointer MULTIEQUAL (phi node) handling.

Verifies that phi nodes resolve all arms, agree-on-base logic,
disagree handling, and cycle-safe recursion via visited sets.
"""

from binprobe.pcode.analysis.pointers import resolve_pointer

from .._pcode_builders import A0, const, mkfunc, op, vn

# A second param varnode for disagree tests.
A1 = {
    "vn": "a1",
    "highvar": "param_2",
    "storage": {"description": "a1:4", "kind": "register"},
}


class TestResolvePointerPhi:
    def test_phi_arms_agree_same_base_same_offset(self):
        """MULTIEQUAL with two arms both resolving to param_1 + 0x10."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v0", ins=[vn("a0"), const(0x10)]),
                op(1, "INT_ADD", out="v1", ins=[vn("a0"), const(0x10)]),
                op(2, "MULTIEQUAL", out="vphi", ins=[vn("v0"), vn("v1")]),
            ],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vphi") == ("param_1/a0:4", 0x10)

    def test_phi_arms_agree_base_different_offset(self):
        """Two arms: param_1+0x10 and param_1+0x20. Same base, offset collapses to 0."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v0", ins=[vn("a0"), const(0x10)]),
                op(1, "INT_ADD", out="v1", ins=[vn("a0"), const(0x20)]),
                op(2, "MULTIEQUAL", out="vphi", ins=[vn("v0"), vn("v1")]),
            ],
            varnodes=[A0],
        )
        base, off = resolve_pointer(f, "vphi")
        assert base == "param_1/a0:4"
        # Offset is indeterminate when arms disagree; falls back to 0
        assert off == 0

    def test_phi_arms_disagree_on_base(self):
        """Two arms: param_1+0x10 and param_2+0x10. Bases disagree -> None."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v0", ins=[vn("a0"), const(0x10)]),
                op(1, "INT_ADD", out="v1", ins=[vn("a1"), const(0x10)]),
                op(2, "MULTIEQUAL", out="vphi", ins=[vn("v0"), vn("v1")]),
            ],
            varnodes=[A0, A1],
        )
        base, _ = resolve_pointer(f, "vphi")
        assert base is None

    def test_phi_cycle_does_not_recurse(self):
        """MULTIEQUAL where one arm loops back. Must not infinite-recurse."""
        # vphi = MULTIEQUAL(v0, vphi2)
        # vphi2 = MULTIEQUAL(vphi, v0)
        # v0 = param_1 + 0x10
        # The cycle vphi -> vphi2 -> vphi should terminate via visited set.
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v0", ins=[vn("a0"), const(0x10)]),
                op(1, "MULTIEQUAL", out="vphi", ins=[vn("v0"), vn("vphi2")]),
                op(2, "MULTIEQUAL", out="vphi2", ins=[vn("vphi"), vn("v0")]),
            ],
            varnodes=[A0],
        )
        # Should terminate cleanly. The cycle arm returns None, so the
        # overall result depends on whether the non-cycle arm resolves.
        # vphi: arm v0 -> (param_1/a0:4, 0x10), arm vphi2 -> cycle detects
        # vphi in visited, returns None -> overall None.
        # This is correct: a phi with a back-edge arm that can't be resolved
        # conservatively returns unknown.
        base, _ = resolve_pointer(f, "vphi")
        assert base is None

    def test_phi_single_input(self):
        """MULTIEQUAL with one input. Same as following that input."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v0", ins=[vn("a0"), const(0x10)]),
                op(1, "MULTIEQUAL", out="vphi", ins=[vn("v0")]),
            ],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vphi") == ("param_1/a0:4", 0x10)

    def test_phi_three_arms_all_agree(self):
        """MULTIEQUAL with three arms, all resolving to same base+offset."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v0", ins=[vn("a0"), const(0x10)]),
                op(1, "INT_ADD", out="v1", ins=[vn("a0"), const(0x10)]),
                op(2, "INT_ADD", out="v2", ins=[vn("a0"), const(0x10)]),
                op(3, "MULTIEQUAL", out="vphi", ins=[vn("v0"), vn("v1"), vn("v2")]),
            ],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vphi") == ("param_1/a0:4", 0x10)

    def test_phi_bare_param_arms_agree(self):
        """MULTIEQUAL where both arms are the same bare parameter (no add)."""
        f = mkfunc(
            ops=[
                op(0, "COPY", out="v0", ins=[vn("a0")]),
                op(1, "COPY", out="v1", ins=[vn("a0")]),
                op(2, "MULTIEQUAL", out="vphi", ins=[vn("v0"), vn("v1")]),
            ],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vphi") == ("param_1/a0:4", 0)

    def test_phi_one_arm_unresolvable(self):
        """One arm resolves, the other has an unknown opcode -> None."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="v0", ins=[vn("a0"), const(0x10)]),
                # v1 defined by FLOAT_ADD, an unhandled opcode that returns
                # an opaque "FLOAT_ADD@addr" base.
                op(1, "FLOAT_ADD", out="v1", ins=[vn("x"), vn("y")], addr="9000"),
                op(2, "MULTIEQUAL", out="vphi", ins=[vn("v0"), vn("v1")]),
            ],
            varnodes=[A0],
        )
        base, _ = resolve_pointer(f, "vphi")
        # Bases differ: param_1/a0:4 vs FLOAT_ADD@9000
        assert base is None

    def test_phi_self_loop_single_arm(self):
        """MULTIEQUAL with only itself as input (degenerate). Returns None."""
        f = mkfunc(
            ops=[
                op(0, "MULTIEQUAL", out="vphi", ins=[vn("vphi")]),
            ],
        )
        base, _ = resolve_pointer(f, "vphi")
        assert base is None

    def test_phi_nested_through_copy(self):
        """MULTIEQUAL arms go through COPY ops before reaching base."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vadd", ins=[vn("a0"), const(0x10)]),
                op(1, "COPY", out="v0", ins=[vn("vadd")]),
                op(2, "COPY", out="v1", ins=[vn("vadd")]),
                op(3, "MULTIEQUAL", out="vphi", ins=[vn("v0"), vn("v1")]),
            ],
            varnodes=[A0],
        )
        assert resolve_pointer(f, "vphi") == ("param_1/a0:4", 0x10)
