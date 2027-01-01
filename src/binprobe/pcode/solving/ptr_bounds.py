"""Non-negativity proof for search-function pointer differences.

A length computed as ``strchr(h, c) - h`` (or any :data:`SEARCH_SINKS`
function) is either non-negative — the found position is at or after the
haystack start — or the result of a NULL return (``NULL - h``, a huge negative
value). When a dominating branch excludes the NULL case, the difference is
provably non-negative, so the guard solver must not report the signed-wrap
bypass artifact where a "negative" length slips past a signed guard and becomes
a giant unsigned copy.

This is sound: a genuinely signed length (no search call, no dominating NULL
check, or a subtrahend that is not exactly the haystack) returns ``False``, so
the real signed-bypass bug class is still detected. The subtrahend must equal
the haystack (``s == h``); ``h + k`` with ``k > 0`` is rejected because the
searched character can legitimately precede the offset, making the difference
negative even on the non-NULL path.
"""

from ..analysis.dataflow import TRANSPARENT_OPS
from ..analysis.sinks import SEARCH_SINKS
from ..ir.model import input_vn

_NULL_CMP = {"INT_EQUAL", "INT_NOTEQUAL"}


def _strip(func, vn):
    """Follow transparent ops (CAST/COPY/ZEXT/...) back to the root varnode."""
    seen = set()
    while vn is not None and vn not in seen:
        seen.add(vn)
        dop = func.def_op(vn)
        if dop is None or dop.get("op") not in TRANSPARENT_OPS:
            return vn
        ins = dop.get("inputs", [])
        if not ins:
            return vn
        vn = input_vn(ins[0])
    return vn


def _search_call(func, vn):
    """If vn (after stripping transparent ops) is defined by a SEARCH_SINKS
    call, return ``(result_vn, haystack_vn)``; else ``(None, None)``."""
    root = _strip(func, vn)
    if root is None:
        return None, None
    dop = func.def_op(root)
    if dop is None or dop.get("op") not in ("CALL", "CALLIND"):
        return None, None
    seq = dop.get("seq")
    for c in func.calls:
        if c.get("seq") == seq and c.get("callee") in SEARCH_SINKS:
            args = c.get("args", [])
            hi = SEARCH_SINKS[c["callee"]]
            if hi < len(args):
                return root, input_vn(args[hi])
    return None, None


def _null_checked(func, result_vn, dom, guard_block):
    """True if a CBRANCH on ``result == 0`` / ``result != 0`` dominates
    ``guard_block`` on its not-null edge — so the difference is reached only
    when the search result is non-NULL."""
    for o in func.ops:
        if o.get("op") != "CBRANCH":
            continue
        blk = func.block_of_seq.get(o["seq"])
        if blk is None:
            continue
        ins = o.get("inputs", [])
        if len(ins) < 2:
            continue
        cond = func.def_op(input_vn(ins[1]))
        if cond is None or cond.get("op") not in _NULL_CMP:
            continue
        cin = cond.get("inputs", [])
        has_zero = any("const" in x and x.get("const") == 0 for x in cin)
        operand = next((input_vn(x) for x in cin if "vn" in x), None)
        if not has_zero or _strip(func, operand) != result_vn:
            continue
        succ = func.blocks_by_id.get(blk, {}).get("succ", [])
        if len(succ) != 2:
            continue
        false_b, true_b = succ[0], succ[1]
        # not-null edge: INT_NOTEQUAL -> true edge, INT_EQUAL -> false edge
        not_null = true_b if cond["op"] == "INT_NOTEQUAL" else false_b
        if not_null is not None and dom.dominates(not_null, guard_block):
            return True
    return False


def pointer_diff_nonneg(func, len_vn, dom, guard_block):
    """True if ``len_vn`` is a provably non-negative search-function pointer
    difference: ``search(h, ...) - h`` with a dominating NULL check on the
    search result. See module docstring for the soundness argument."""
    if dom is None or guard_block is None or len_vn is None:
        return False
    dop = func.def_op(_strip(func, len_vn))
    if dop is None or dop.get("op") != "INT_SUB":
        return False
    ins = dop.get("inputs", [])
    if len(ins) < 2 or "const" in ins[0] or "const" in ins[1]:
        return False
    result_vn, haystack = _search_call(func, input_vn(ins[0]))
    if result_vn is None or haystack is None:
        return False
    if _strip(func, input_vn(ins[1])) != _strip(func, haystack):
        return False
    return _null_checked(func, result_vn, dom, guard_block)
