"""Interprocedural constant-recovery callbacks for the detector.

Two closures the detector threads into guard/slice reasoning so a value that is
opaque within one function can still be pinned from its surroundings:

- ``resolve_callee`` recovers a constant a small pure *callee* returns (downward).
- ``resolve_param`` recovers the constant a function's *callers* pass for one of
  its own parameters (upward), turning a guard like ``len < param_N`` into a
  concrete bound.

Both cache their results; both return ``None`` on any failure so the caller is
strictly more informed, never less.
"""

from __future__ import annotations


def make_resolve_callee(decomp_dir):
    """Build a resolve_callee callback for interprocedural constant recovery."""
    from .analysis.callers import find_caller_pcode, load_func

    _cache: dict = {}

    def resolve(callee_name, callee_addr):
        if callee_addr in _cache:
            return _cache[callee_addr]
        paths = find_caller_pcode(decomp_dir, [callee_addr])
        path = paths.get(callee_addr)
        result = load_func(path) if path else None
        _cache[callee_addr] = result
        return result

    return resolve


def make_resolve_param(func, caller_ctx):
    """Build a resolve_param callback: a guard-bound varnode → caller constant.

    Resolves a bound operand that is one of *func*'s own parameters to the
    constant all its callers pass (via :func:`caller_arg_constants`), returning
    the max of the set as a conservative upper bound. ``None`` when there is no
    caller context, the operand is not a parameter, or callers disagree — so the
    guard checker is strictly more informed, never less. Results are cached per
    varnode (``caller_arg_constants`` loads caller pcode).
    """
    if caller_ctx is None:
        return None
    from .analysis.callers import caller_arg_constants

    _cache: dict = {}

    def resolve(vn_id):
        if vn_id in _cache:
            return _cache[vn_id]
        consts = caller_arg_constants(func, vn_id, caller_ctx)
        result = max(consts) if consts else None
        _cache[vn_id] = result
        return result

    return resolve
