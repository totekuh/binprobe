"""Polarity-aware partial-encoding tests for solver._build_condition.

Dropping an un-encodable child of a boolean node is sound only when the node
is an *effective conjunction* in the current polarity (``is_and == pol``):
there the omission merely widens the feasible set. Dropping a disjunct, or a
conjunct under negation, narrows it and could flip a real SAT→UNSAT, so the
whole node must return ``None`` (branch left unconstrained = conservative).
"""

from _pcode_builders import const, mkfunc, op, vn
from z3 import BitVec

from binprobe.pcode.solving.solver import _build_condition


def _or_func(node_op):
    """Func with ``node_op(cmpA, cmpB)`` where cmpA is encodable (len<=64) and
    cmpB compares two unrelated varnodes (no length operand → un-encodable)."""
    f = mkfunc(
        ops=[
            op(0, "INT_LESSEQUAL", out="vcA", ins=[vn("len"), const(64)]),
            op(1, "INT_NOTEQUAL", out="vcB", ins=[vn("vx"), vn("vy")]),
            op(2, node_op, out="vnode", ins=[vn("vcA"), vn("vcB")]),
        ]
    )
    # Only cmpA's operand 0 is the length; cmpB has no length operand.
    len_idx_map = {(0, 0): True}
    return f, len_idx_map


def _build(f, len_idx_map, pol):
    len_bv = BitVec("length", 32)
    return _build_condition(
        f,
        "vnode",
        0,
        32,
        len_bv,
        len_idx_map,
        set(),
        symbolic=True,
        pol=pol,
        conservative_keep=True,
    )


class TestOrDropUnsound:
    def test_or_positive_polarity_returns_none(self):
        """OR in positive polarity: dropping the un-encodable disjunct would
        narrow the set → whole node unencodable (None)."""
        f, m = _or_func("BOOL_OR")
        assert _build(f, m, pol=True) is None

    def test_or_negative_polarity_drops_safely(self):
        """OR under negation is an effective conjunction (De Morgan) →
        dropping the disjunct is safe; the encodable disjunct survives."""
        f, m = _or_func("BOOL_OR")
        assert _build(f, m, pol=False) is not None


class TestAndDrop:
    def test_and_positive_polarity_drops_safely(self):
        """AND in positive polarity: dropping a conjunct widens → safe."""
        f, m = _or_func("BOOL_AND")
        assert _build(f, m, pol=True) is not None

    def test_and_negative_polarity_returns_none(self):
        """AND under negation distributes to OR → dropping a conjunct narrows
        the negated result → whole node unencodable (None)."""
        f, m = _or_func("BOOL_AND")
        assert _build(f, m, pol=False) is None


class TestFullyEncodableUnaffected:
    def test_or_both_encodable_positive(self):
        """When every child encodes, nothing is dropped regardless of polarity."""
        f = mkfunc(
            ops=[
                op(0, "INT_LESSEQUAL", out="vcA", ins=[vn("len"), const(64)]),
                op(1, "INT_LESSEQUAL", out="vcB", ins=[vn("len"), const(128)]),
                op(2, "BOOL_OR", out="vnode", ins=[vn("vcA"), vn("vcB")]),
            ]
        )
        m = {(0, 0): True, (1, 0): True}
        assert _build(f, m, pol=True) is not None


class TestLenientDefaultUnchanged:
    """conservative_keep defaults False (guard checker / int-overflow): a
    dropped disjunct is silently tolerated — the historical behavior that the
    maximize-based guard checker relies on."""

    def test_or_positive_lenient_keeps_encodable_part(self):
        f, m = _or_func("BOOL_OR")
        len_bv = BitVec("length", 32)
        # No conservative_keep → old lenient behavior: the encodable disjunct
        # survives even though the other was dropped.
        r = _build_condition(f, "vnode", 0, 32, len_bv, m, set(), symbolic=True, pol=True)
        assert r is not None
