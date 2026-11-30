"""Shared helpers for function-scope checkers."""

from ..analysis.dataflow import SliceTooLarge, backward_slice
from ..ir.model import input_vn


def build_branches(func):
    """Extract CBRANCH info tuples from the function."""
    branches = []
    for o in func.ops:
        if o.get("op") != "CBRANCH":
            continue
        blk = func.block_of_seq.get(o["seq"])
        if blk is None:
            continue
        inputs = o.get("inputs", [])
        if len(inputs) < 2:
            continue
        cv = input_vn(inputs[1])
        if cv is None:
            continue
        succ = func.blocks_by_id.get(blk, {}).get("succ", [])
        if len(succ) != 2:
            continue
        branches.append((blk, succ[0], succ[1], cv))
    return branches


def make_slice_cache(func):
    """Build a memoizing backward-slice function.

    Returns ``None`` (not empty set) when :class:`SliceTooLarge` is raised,
    so callers can distinguish "empty slice" from "slice too large to compute".
    """
    cache: dict = {}
    _MISSING = object()

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        hit = cache.get(key, _MISSING)
        if hit is _MISSING:
            try:
                hit, _ = backward_slice(func, start)
            except SliceTooLarge:
                hit = None
            cache[key] = hit
        return hit

    return sliced


def addr_int(hex_str):
    """Parse a hex address string to int."""
    return int(hex_str, 16)
