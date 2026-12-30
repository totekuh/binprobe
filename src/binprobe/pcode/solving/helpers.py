"""Shared helpers for function-scope checkers."""

import logging

from ..analysis.dataflow import TRANSPARENT_OPS, SliceTooLarge, backward_slice
from ..ir.model import input_const, input_vn, op_output_vn

log = logging.getLogger(__name__)

_MIN_DISPATCH_CONSTS = 3
# Only equality tests indicate a switch/cascade dispatch; ordering compares are
# range/bound checks (see dispatch_variables).
_EQUALITY_OPS = frozenset({"INT_EQUAL", "INT_NOTEQUAL"})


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


def make_slice_cache(func, resolve_callee=None):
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
                hit, _ = backward_slice(func, start, resolve_callee=resolve_callee)
            except SliceTooLarge:
                hit = None
            cache[key] = hit
        return hit

    return sliced


def determine_polarity(dom, true_block, false_block, target_blocks):
    """Which CBRANCH successor dominates all *target_blocks*? ``True``/``False``/``None``."""
    if true_block is not None and all(
        dom.dominates(true_block, t) or true_block == t for t in target_blocks
    ):
        return True
    if false_block is not None and all(
        dom.dominates(false_block, t) or false_block == t for t in target_blocks
    ):
        return False
    return None


def build_len_idx_map(cmp_list, cond_slice, length_vns, sliced=None):
    """Map compare operands that intersect *length_vns* to their operand index.

    Returns ``{(compare_seq, operand_index): True}``.  When *sliced* is given
    (a memoising backward-slice function), operand slices are intersected with
    *length_vns* for deeper matching; otherwise direct membership is used.
    """
    m: dict = {}
    for cmp_op in cmp_list:
        if op_output_vn(cmp_op) not in cond_slice:
            continue
        ins = cmp_op.get("inputs", [])
        if len(ins) < 2:
            continue
        in0, in1 = input_vn(ins[0]), input_vn(ins[1])
        if sliced:
            s0 = sliced([in0]) if in0 else None
            s1 = sliced([in1]) if in1 else None
            h0 = bool(s0 & length_vns) if s0 is not None else False
            h1 = bool(s1 & length_vns) if s1 is not None else False
        else:
            h0 = in0 in length_vns if in0 else False
            h1 = in1 in length_vns if in1 else False
        if h0 == h1:
            continue
        m[(cmp_op["seq"], 0 if h0 else 1)] = True
    return m


def dispatch_variables(func, cmp_list):
    """Varnode roots compared against 3+ distinct constants (switch-like dispatch).

    Returns a frozenset of root varnode ids.  When a compare operand is a
    constant and the other is a varnode, the varnode is followed backward
    through TRANSPARENT_OPS to its defining root.  Roots that appear with
    3+ distinct constant counterparts are classified as dispatch variables
    (type-tag switches, IE-ID cascades) rather than size guards.

    Only **equality** compares (``INT_EQUAL``/``INT_NOTEQUAL``) count toward
    dispatch classification: a switch/cascade tests ``x == tag``.  Ordering
    compares (``INT_SLESS`` etc.) against constants are range/bound checks, and a
    size parameter naturally accrues several (``n < 1``, ``n < 3``, ``n < 4``) —
    counting those misclassified a genuine capacity parameter as a dispatch
    variable, which then made the guard checker ignore its real size guard.
    """
    consts_per_root: dict[str, set[int]] = {}
    for cmp_op in cmp_list:
        if cmp_op.get("op") not in _EQUALITY_OPS:
            continue
        ins = cmp_op.get("inputs", [])
        if len(ins) < 2:
            continue
        c0, c1 = input_const(ins[0]), input_const(ins[1])
        v0, v1 = input_vn(ins[0]), input_vn(ins[1])
        if c0 is not None and v1 is not None:
            root = _root_vn(func, v1)
            consts_per_root.setdefault(root, set()).add(c0)
        elif c1 is not None and v0 is not None:
            root = _root_vn(func, v0)
            consts_per_root.setdefault(root, set()).add(c1)
    return frozenset(r for r, cs in consts_per_root.items() if len(cs) >= _MIN_DISPATCH_CONSTS)


def _root_vn(func, vn_id):
    """Follow TRANSPARENT_OPS to the root varnode id."""
    seen: set[str] = set()
    while vn_id and vn_id not in seen:
        seen.add(vn_id)
        dop = func.def_op(vn_id)
        if dop is None or dop.get("op") not in TRANSPARENT_OPS:
            return vn_id
        first = input_vn(dop.get("inputs", [None])[0])
        if first is None:
            return vn_id
        vn_id = first
    return vn_id


MAX_STORE_OFFSET = 0x100000


def addr_int(hex_str):
    """Parse a hex address string to int, returning 0 on bad input."""
    try:
        return int(hex_str, 16)
    except (TypeError, ValueError):
        log.warning("malformed hex address: %r", hex_str)
        return 0


def base_candidate(func, sink_addr=0, **overrides):
    """Common candidate keys with defaults. Thin wrapper around Candidate."""
    from ..candidate import Candidate

    return Candidate.from_func(func, sink_addr, **overrides).to_dict()
