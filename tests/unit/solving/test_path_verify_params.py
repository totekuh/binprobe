"""Tests for path_verify parameter-root exclusion.

Verifies that path_verify doesn't treat values derived from the same
parameter root as constraints on the copy length. A guard on
``*(param_1)`` should not constrain a memcpy whose length derives from
``*(param_1 + 4)`` — they share a root but are different values.
"""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.sinks import find_sinks
from binprobe.pcode.solving.path_verify import verify_path

INP_VN = {
    "vn": "v_inp",
    "highvar": "param_1",
    "storage": {"description": "RDI:8", "kind": "register"},
}
BUF_VN = {
    "vn": "v_buf",
    "highvar": "param_2",
    "storage": {"description": "RSI:8", "kind": "register"},
}
LEN_VN = {
    "vn": "v_len",
    "highvar": "param_3",
    "storage": {"description": "RDX:8", "kind": "register"},
}


class TestDerivedFromSameParamNotEncoded:
    def test_typenum_guard_does_not_constrain_length(self):
        """Guard on *(param_1) == 4, length from *(param_1 + 4).
        Both derive from param_1 but are different values.
        path_verify should NOT encode the guard as length == 4."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="v_alloc", addr="1000"),
                op(1, "LOAD", out="v_type", ins=[vn("v_sp"), vn("v_inp")]),
                op(2, "INT_EQUAL", out="v_cmp", ins=[vn("v_type"), const(4)]),
                op(3, "CBRANCH", ins=[vn("vt"), vn("v_cmp")], addr="100c"),
                op(4, "PTRADD", out="v_inp4", ins=[vn("v_inp"), const(4), const(1)]),
                op(5, "LOAD", out="v_dlen", ins=[vn("v_sp"), vn("v_inp4")]),
                op(6, "CALL", addr="1020"),
                op(7, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2, 3]),
                blk(1, [0], [], [4, 5, 6]),
                blk(2, [0], [], [7]),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(256)]),
                    (6, "memcpy", [vn("v_alloc"), vn("v_inp4"), vn("v_dlen", 4)]),
                ]
            ),
            varnodes=[INP_VN, BUF_VN],
        )
        sink = find_sinks(f)[0]
        result = verify_path(f, sink, 256, 32)
        assert result is not False, (
            "guard on *(param_1) must not constrain length from *(param_1+4)"
        )


class TestDirectParamGuardStillEncoded:
    def test_guard_on_length_param_encoded(self):
        """Guard: param_3 < 64. Length: param_3. Same varnode.
        path_verify should encode the guard. UNSAT when cap=64."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="v_alloc", addr="1000"),
                op(1, "INT_LESS", out="v_cmp", ins=[vn("v_len"), const(64)]),
                op(2, "CBRANCH", ins=[vn("vt"), vn("v_cmp")], addr="100c"),
                op(3, "CALL", addr="1020"),
                op(4, "RETURN"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),
                blk(2, [0], [], [4]),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "memcpy", [vn("v_alloc"), vn("v_buf"), vn("v_len", 4)]),
                ]
            ),
            varnodes=[BUF_VN, LEN_VN],
        )
        sink = find_sinks(f)[0]
        result = verify_path(f, sink, 64, 32)
        assert result is False, "guard on length param directly should produce UNSAT"

    def test_guard_on_intermediate_varnode_encoded(self):
        """Guard: (param_3 + 10) < 64. Length: param_3 + 10.
        The compare input (sum varnode) is ON the length's def-chain.
        path_verify should encode it."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="v_alloc", addr="1000"),
                op(1, "INT_ADD", out="v_sum", ins=[vn("v_len"), const(10)]),
                op(2, "INT_LESS", out="v_cmp", ins=[vn("v_sum"), const(64)]),
                op(3, "CBRANCH", ins=[vn("vt"), vn("v_cmp")], addr="100c"),
                op(4, "CALL", addr="1020"),
                op(5, "RETURN"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2, 3]),
                blk(1, [0], [], [4]),
                blk(2, [0], [], [5]),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (4, "memcpy", [vn("v_alloc"), vn("v_buf"), vn("v_sum", 4)]),
                ]
            ),
            varnodes=[BUF_VN, LEN_VN],
        )
        sink = find_sinks(f)[0]
        result = verify_path(f, sink, 64, 32)
        assert result is False, (
            "guard on intermediate varnode in length chain should produce UNSAT"
        )


class TestNoConstraintsReturnsNone:
    def test_unrelated_guard_produces_no_constraints(self):
        """Guard on *(param_1), length from param_3. No shared varnodes.
        path_verify returns None (no encodable constraints)."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="v_alloc", addr="1000"),
                op(1, "LOAD", out="v_type", ins=[vn("v_sp"), vn("v_inp")]),
                op(2, "INT_EQUAL", out="v_cmp", ins=[vn("v_type"), const(4)]),
                op(3, "CBRANCH", ins=[vn("vt"), vn("v_cmp")], addr="100c"),
                op(4, "CALL", addr="1020"),
                op(5, "RETURN"),
            ],
            blocks=[
                blk(0, [], [1, 2], [0, 1, 2, 3]),
                blk(1, [0], [], [4]),
                blk(2, [0], [], [5]),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (4, "memcpy", [vn("v_alloc"), vn("v_buf"), vn("v_len", 4)]),
                ]
            ),
            varnodes=[INP_VN, BUF_VN, LEN_VN],
        )
        sink = find_sinks(f)[0]
        result = verify_path(f, sink, 64, 32)
        assert result is None, "unrelated guard produces no constraints"
