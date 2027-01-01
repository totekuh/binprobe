"""Unit tests for operand_upper_bound — recursive tree-walk bounding."""

from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.solving.operand_bounds import operand_upper_bound

W = 32


def _strlen_call(seq, callee_vn, buf_vn, out_vn):
    """Build a CALL op + call record for strlen."""
    return op(seq, "CALL", out=out_vn, ins=[vn(callee_vn), vn(buf_vn)])


def _calls(entries):
    return [{"seq": s, "callee": c, "args": a, "callee_addr": "0"} for s, c, a in entries]


class TestTreeWalk:
    def test_constant_add(self):
        """INT_ADD(#10, #20) → 30."""
        f = mkfunc(ops=[op(0, "INT_ADD", out="v", ins=[const(10), const(20)])])
        assert operand_upper_bound(f, "v", W) == 30

    def test_constant_mult(self):
        """INT_MULT(#5, #6) → 30."""
        f = mkfunc(ops=[op(0, "INT_MULT", out="v", ins=[const(5), const(6)])])
        assert operand_upper_bound(f, "v", W) == 30

    def test_strlen_local_buffer(self):
        """strlen(stack_local_32) → bound 32."""
        f = mkfunc(
            ops=[op(0, "CALL", out="v", ins=[vn("tgt"), vn("buf")])],
            calls=_calls([(0, "strlen", [vn("buf")])]),
            locals=[
                {
                    "name": "buf",
                    "size": 32,
                    "storage": {"kind": "stack", "stack_offset": -48},
                    "type": "char[32]",
                }
            ],
            varnodes=[{"vn": "buf", "storage": {"kind": "stack", "stack_offset": -48}}],
        )
        assert operand_upper_bound(f, "v", W) == 32

    def test_add_strlen_and_const(self):
        """INT_ADD(strlen(local_32), #4) → 36."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="slen", ins=[vn("tgt"), vn("buf")]),
                op(1, "INT_ADD", out="v", ins=[vn("slen"), const(4)]),
            ],
            calls=_calls([(0, "strlen", [vn("buf")])]),
            locals=[
                {
                    "name": "buf",
                    "size": 32,
                    "storage": {"kind": "stack", "stack_offset": -48},
                    "type": "char[32]",
                }
            ],
            varnodes=[{"vn": "buf", "storage": {"kind": "stack", "stack_offset": -48}}],
        )
        assert operand_upper_bound(f, "v", W) == 36

    def test_add_two_strlens_plus_const(self):
        """INT_ADD(INT_ADD(strlen(a), strlen(b)), #4) → cap_a + cap_b + 4."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="sa", ins=[vn("tgt"), vn("bufa")]),
                op(1, "CALL", out="sb", ins=[vn("tgt"), vn("bufb")]),
                op(2, "INT_ADD", out="sum", ins=[vn("sa"), vn("sb")]),
                op(3, "INT_ADD", out="v", ins=[vn("sum"), const(4)]),
            ],
            calls=_calls(
                [
                    (0, "strlen", [vn("bufa")]),
                    (1, "strlen", [vn("bufb")]),
                ]
            ),
            locals=[
                {
                    "name": "bufa",
                    "size": 32,
                    "storage": {"kind": "stack", "stack_offset": -64},
                    "type": "char[32]",
                },
                {
                    "name": "bufb",
                    "size": 96,
                    "storage": {"kind": "stack", "stack_offset": -160},
                    "type": "char[96]",
                },
            ],
            varnodes=[
                {"vn": "bufa", "storage": {"kind": "stack", "stack_offset": -64}},
                {"vn": "bufb", "storage": {"kind": "stack", "stack_offset": -160}},
            ],
        )
        assert operand_upper_bound(f, "v", W) == 132  # 32 + 96 + 4

    def test_mult_strlen_const(self):
        """INT_MULT(strlen(local_32), #4) → 128."""
        f = mkfunc(
            ops=[
                op(0, "CALL", out="slen", ins=[vn("tgt"), vn("buf")]),
                op(1, "INT_MULT", out="v", ins=[vn("slen"), const(4)]),
            ],
            calls=_calls([(0, "strlen", [vn("buf")])]),
            locals=[
                {
                    "name": "buf",
                    "size": 32,
                    "storage": {"kind": "stack", "stack_offset": -48},
                    "type": "char[32]",
                }
            ],
            varnodes=[{"vn": "buf", "storage": {"kind": "stack", "stack_offset": -48}}],
        )
        assert operand_upper_bound(f, "v", W) == 128  # 32 * 4

    def test_and_mask(self):
        """INT_AND(x, 0xFF) → 255."""
        f = mkfunc(ops=[op(0, "INT_AND", out="v", ins=[vn("x"), const(0xFF)])])
        assert operand_upper_bound(f, "v", W) == 255

    def test_left_shift(self):
        """INT_LEFT(#10, #3) → 80."""
        f = mkfunc(ops=[op(0, "INT_LEFT", out="v", ins=[const(10), const(3)])])
        assert operand_upper_bound(f, "v", W) == 80

    def test_cast_passthrough(self):
        """CAST passes through to inner bound."""
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="inner", ins=[const(10), const(20)]),
                op(1, "CAST", out="v", ins=[vn("inner")]),
            ]
        )
        assert operand_upper_bound(f, "v", W) == 30

    def test_unknown_call_returns_none(self):
        """CALL to non-strlen function → None."""
        f = mkfunc(
            ops=[op(0, "CALL", out="v", ins=[vn("tgt"), vn("arg")])],
            calls=_calls([(0, "some_func", [vn("arg")])]),
        )
        assert operand_upper_bound(f, "v", W) is None

    def test_load_returns_none(self):
        """LOAD → None (unbounded)."""
        f = mkfunc(ops=[op(0, "LOAD", out="v", ins=[const(0), vn("addr")])])
        assert operand_upper_bound(f, "v", W) is None

    def test_param_leaf_returns_none(self):
        """Bare parameter (no def) → None."""
        f = mkfunc(ops=[])
        assert operand_upper_bound(f, "param_1", W) is None

    def test_overflow_bound_returns_none(self):
        """When combined bound exceeds 2^width, return None (wrap still possible)."""
        # strlen(huge_buf) * 1048576 → 4096 * 1048576 = 4GB → exceeds 2^32
        f = mkfunc(
            ops=[
                op(0, "CALL", out="slen", ins=[vn("tgt"), vn("buf")]),
                op(1, "INT_MULT", out="v", ins=[vn("slen"), const(1048576)]),
            ],
            calls=_calls([(0, "strlen", [vn("buf")])]),
            locals=[
                {
                    "name": "buf",
                    "size": 4096,
                    "storage": {"kind": "stack", "stack_offset": -8192},
                    "type": "char[4096]",
                }
            ],
            varnodes=[{"vn": "buf", "storage": {"kind": "stack", "stack_offset": -8192}}],
        )
        assert operand_upper_bound(f, "v", W) is None  # 4096*1048576 >= 2^32

    def test_zext_returns_none(self):
        """INT_ZEXT → None (source may overflow at narrower width)."""
        f = mkfunc(ops=[op(0, "INT_ZEXT", out="v", ins=[vn("src", size=4)])])
        assert operand_upper_bound(f, "v", 64) is None

    def test_strlen_unknown_buffer_returns_none(self):
        """strlen(param_ptr) with no capacity → None."""
        f = mkfunc(
            ops=[op(0, "CALL", out="v", ins=[vn("tgt"), vn("ptr")])],
            calls=_calls([(0, "strlen", [vn("ptr")])]),
        )
        assert operand_upper_bound(f, "v", W) is None

    def test_cycle_terminates(self):
        """Cycle in def chain → None, doesn't hang."""
        f = mkfunc(
            ops=[
                op(0, "COPY", out="a", ins=[vn("b")]),
                op(1, "COPY", out="b", ins=[vn("a")]),
            ]
        )
        assert operand_upper_bound(f, "a", W) is None


class TestCyclicPhi:
    """MULTIEQUAL cycles through two phi nodes must terminate, not RecursionError."""

    def test_cyclic_phi_pair_terminates(self):
        """phi_A -> INT_ADD -> phi_B -> phi_A: must return None, not crash."""
        f = mkfunc(
            ops=[
                op(0, "MULTIEQUAL", out="phiA", ins=[const(10), vn("addB")]),
                op(1, "INT_ADD", out="addB", ins=[vn("phiB"), const(5)]),
                op(2, "MULTIEQUAL", out="phiB", ins=[const(20), vn("phiA")]),
            ]
        )
        assert operand_upper_bound(f, "phiA", W) is None

    def test_cyclic_phi_with_bounded_const_path(self):
        """One phi input is const (bounded), other leads to cycle: still None."""
        f = mkfunc(
            ops=[
                op(0, "MULTIEQUAL", out="phiA", ins=[const(42), vn("phiB")]),
                op(1, "MULTIEQUAL", out="phiB", ins=[const(99), vn("phiA")]),
            ]
        )
        assert operand_upper_bound(f, "phiA", W) is None
