"""Fix 2: parameter guard-bound resolution in ``check_guard_overflow``.

A guard whose bound operand is one of the function's own parameters
(``len < param_N``) folds to no constant on its own. When a ``resolve_param``
callback supplies the constant the callers pass, the solver finds a real
ceiling instead of reporting ``no_upper_bound`` — which is what let the
FUN_00012060 class of false positive fire. These tests stub ``resolve_param``
so they exercise the solver wiring in isolation from ``caller_arg_constants``.
"""

from _pcode_builders import mkfunc, op, vn

from binprobe.pcode.solving.solver import check_guard_overflow


def _len_idx_map_for(cmp_seq, len_operand_idx):
    return {(cmp_seq, len_operand_idx): True}


class TestParamBoundResolution:
    def test_param_bound_resolved_finds_ceiling(self):
        # len <= param_bound, where param_bound is a bare parameter (no def op).
        # resolve_param supplies the caller constant 0x400. Capacity 64 → the
        # resolved guard admits 0x400 > 64 → a real mismatch, guard_const 0x400.
        f = mkfunc(ops=[op(0, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("param")])])
        lim = _len_idx_map_for(0, 0)
        rp = lambda v: 0x400 if v == "param" else None  # noqa: E731
        r = check_guard_overflow(f, f.ops[0], 0, "vc", True, 64, 32, lim, resolve_param=rp)
        assert r is not None and r != "no_upper_bound"
        assert r["guard_const"] == 0x400
        assert r["max_len"] == 0x400

    def test_param_bound_resolved_within_capacity_tight(self):
        # Same shape, capacity 0x400, guard len <= 0x400 → max 0x400 == capacity
        # → tight (None), still NOT no_upper_bound (an upper bound was found, so
        # the unguarded checker backs off).
        f = mkfunc(ops=[op(0, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("param")])])
        lim = _len_idx_map_for(0, 0)
        rp = lambda v: 0x400 if v == "param" else None  # noqa: E731
        r = check_guard_overflow(f, f.ops[0], 0, "vc", True, 0x400, 32, lim, resolve_param=rp)
        assert r is None  # tight; crucially not "no_upper_bound"

    def test_param_bound_unresolved_unchanged(self):
        # resolve_param returns None (callers disagree / not a param) → behavior
        # is exactly as before: no constant ceiling → no_upper_bound.
        f = mkfunc(ops=[op(0, "INT_LESSEQUAL", out="vc", ins=[vn("len"), vn("param")])])
        lim = _len_idx_map_for(0, 0)
        r = check_guard_overflow(
            f, f.ops[0], 0, "vc", True, 64, 32, lim, resolve_param=lambda v: None
        )
        assert r == "no_upper_bound"

    def test_param_lower_bound_not_falsely_bounded(self):
        # param <= len (lower bound on the length). Even with the param resolved
        # to a constant, this does NOT upper-bound the length: the maximize
        # yields the full range → no_upper_bound. Resolution must not fabricate a
        # ceiling from a lower-bound guard (no CVE-2017-14491-style regression).
        f = mkfunc(ops=[op(0, "INT_LESSEQUAL", out="vc", ins=[vn("param"), vn("len")])])
        lim = _len_idx_map_for(0, 1)
        rp = lambda v: 0x400 if v == "param" else None  # noqa: E731
        r = check_guard_overflow(f, f.ops[0], 1, "vc", True, 8, 32, lim, resolve_param=rp)
        assert r == "no_upper_bound"
