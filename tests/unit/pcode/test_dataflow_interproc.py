"""Unit tests for interprocedural backward slice (Phase 1: constant recovery)."""

from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.dataflow import backward_slice, resolve_const


def _callee_returns_const(value):
    """Build a small callee Func that returns a constant."""
    return mkfunc(
        ops=[
            op(0, "COPY", out="vret", ins=[const(value)]),
            op(1, "RETURN", ins=[const(0), vn("vret")]),
        ],
    )


def _callee_void():
    """Void callee — RETURN with no value."""
    return mkfunc(ops=[op(0, "RETURN", ins=[const(0)])])


def _callee_with_load():
    """Callee returns a LOAD (impure — not a constant)."""
    return mkfunc(
        ops=[
            op(0, "LOAD", out="vval", ins=[const(0), vn("vaddr")]),
            op(1, "RETURN", ins=[const(0), vn("vval")]),
        ],
    )


def _callee_large(n=60):
    """Callee with many ops (exceeds _MAX_CALLEE_OPS)."""
    ops = [op(i, "COPY", out=f"v{i}", ins=[const(i)]) for i in range(n)]
    ops.append(op(n, "RETURN", ins=[const(0), vn("v0")]))
    return mkfunc(ops=ops)


def _callee_two_returns():
    """Callee with two RETURNs returning different constants."""
    return mkfunc(
        ops=[
            op(0, "COPY", out="va", ins=[const(100)]),
            op(1, "RETURN", ins=[const(0), vn("va")]),
            op(2, "COPY", out="vb", ins=[const(200)]),
            op(3, "RETURN", ins=[const(0), vn("vb")]),
        ],
    )


def _make_resolver(callees):
    """Build a resolve_callee callback from a name→Func dict."""

    def resolve(name, addr):
        return callees.get(name)

    return resolve


class TestInterprocConstantRecovery:
    def test_constant_return_recovered(self):
        """CALL to helper returning 512 → 512 appears in consts."""
        callee = _callee_returns_const(512)
        caller = mkfunc(
            ops=[
                op(0, "CALL", out="vcall", addr="2000"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen"), vn("vcall")]),
            ],
            calls=[{"seq": 0, "callee": "get_max", "callee_addr": "2000", "args": []}],
        )
        resolver = _make_resolver({"get_max": callee})
        _, consts = backward_slice(caller, "vcmp", resolve_callee=resolver)
        assert 512 in consts

    def test_no_resolver_same_as_today(self):
        """Without resolve_callee, CALL return is opaque — no constant."""
        caller = mkfunc(
            ops=[
                op(0, "CALL", out="vcall", addr="2000"),
                op(1, "INT_LESS", out="vcmp", ins=[vn("vlen"), vn("vcall")]),
            ],
            calls=[{"seq": 0, "callee": "get_max", "args": []}],
        )
        _, consts = backward_slice(caller, "vcmp")
        assert 512 not in consts

    def test_void_callee_skipped(self):
        """Void function — no crash, no constant recovered."""
        callee = _callee_void()
        caller = mkfunc(
            ops=[
                op(0, "CALL", out="vcall", addr="2000"),
                op(1, "COPY", out="vout", ins=[vn("vcall")]),
            ],
            calls=[{"seq": 0, "callee": "do_nothing", "args": []}],
        )
        resolver = _make_resolver({"do_nothing": callee})
        _, consts = backward_slice(caller, "vout", resolve_callee=resolver)
        assert len(consts) == 0

    def test_large_callee_skipped(self):
        """Callee with >50 ops — treated as opaque."""
        callee = _callee_large(60)
        caller = mkfunc(
            ops=[
                op(0, "CALL", out="vcall", addr="2000"),
                op(1, "COPY", out="vout", ins=[vn("vcall")]),
            ],
            calls=[{"seq": 0, "callee": "big_fn", "args": []}],
        )
        resolver = _make_resolver({"big_fn": callee})
        _, consts = backward_slice(caller, "vout", resolve_callee=resolver)
        assert 0 not in consts

    def test_impure_callee_skipped(self):
        """Callee with LOAD — not pure, treated as opaque."""
        callee = _callee_with_load()
        caller = mkfunc(
            ops=[
                op(0, "CALL", out="vcall", addr="2000"),
                op(1, "COPY", out="vout", ins=[vn("vcall")]),
            ],
            calls=[{"seq": 0, "callee": "read_field", "args": []}],
        )
        resolver = _make_resolver({"read_field": callee})
        _, consts = backward_slice(caller, "vout", resolve_callee=resolver)
        assert len(consts) == 0

    def test_multiple_returns_disagree_skipped(self):
        """Two RETURNs with different constants — opaque."""
        callee = _callee_two_returns()
        caller = mkfunc(
            ops=[
                op(0, "CALL", out="vcall", addr="2000"),
                op(1, "COPY", out="vout", ins=[vn("vcall")]),
            ],
            calls=[{"seq": 0, "callee": "branchy", "args": []}],
        )
        resolver = _make_resolver({"branchy": callee})
        _, consts = backward_slice(caller, "vout", resolve_callee=resolver)
        assert 100 not in consts
        assert 200 not in consts

    def test_unknown_callee_skipped(self):
        """Callee not in resolver — treated as opaque."""
        caller = mkfunc(
            ops=[
                op(0, "CALL", out="vcall", addr="2000"),
                op(1, "COPY", out="vout", ins=[vn("vcall")]),
            ],
            calls=[{"seq": 0, "callee": "unknown_fn", "args": []}],
        )
        resolver = _make_resolver({})
        _, consts = backward_slice(caller, "vout", resolve_callee=resolver)
        assert len(consts) == 0


class TestResolveConst:
    """resolve_const returns the *value* of a varnode, not a stray operand."""

    def test_arith_operand_not_returned(self):
        # INT_ADD(var, 5) is var+5, never 5 — resolve_const must not leak it.
        f = mkfunc(ops=[op(0, "INT_ADD", out="vsum", ins=[vn("vx"), const(5)])])
        assert resolve_const(f, "vsum") is None

    def test_copy_of_const(self):
        f = mkfunc(ops=[op(0, "COPY", out="vc", ins=[const(7)])])
        assert resolve_const(f, "vc") == 7

    def test_transparent_chain_to_const(self):
        # CAST(COPY(const 9)) resolves through transparent ops to 9.
        f = mkfunc(
            ops=[
                op(0, "COPY", out="vc", ins=[const(9)]),
                op(1, "CAST", out="vcast", ins=[vn("vc")]),
            ]
        )
        assert resolve_const(f, "vcast") == 9

    def test_two_const_arith_is_none(self):
        # INT_ADD(const, const): not a value we lift here — returns None.
        f = mkfunc(ops=[op(0, "INT_ADD", out="vsum", ins=[const(3), const(5)])])
        assert resolve_const(f, "vsum") is None
