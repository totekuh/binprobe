"""Tests for search-function pointer-difference non-negativity.

``strchr(h, c) - h`` is non-negative once the NULL return is excluded by a
dominating branch; the guard solver must then not report the signed-wrap
artifact. These pin the soundness boundary: no search call, no dominating NULL
check, or a subtrahend that is not exactly the haystack -> not suppressed.
"""

from binprobe.pcode.ir.cfg import Dominators
from binprobe.pcode.solving.bounds import length_operand_bound
from binprobe.pcode.solving.ptr_bounds import pointer_diff_nonneg

from .._pcode_builders import blk, calls, const, mkfunc, op, vn

# Varnodes: v_hay haystack, v_res strchr result, v_cond null-compare, v_len diff.
# seq layout: 0 strchr CALL, 1 INT_NOTEQUAL, 2 CBRANCH (block 0);
#             3 INT_SUB (block 2, the not-null/ok path).


def _build(
    *,
    search="strchr",
    null_check=True,
    subtrahend="v_hay",
    eq_check=False,
):
    cmp_op = "INT_EQUAL" if eq_check else "INT_NOTEQUAL"
    ops = [
        op(0, "CALL", out="v_res", ins=[vn("tgt"), vn("v_hay"), const(0x22)], addr="1000"),
        op(1, cmp_op, out="v_cond", ins=[vn("v_res"), const(0)], addr="1004"),
        op(2, "CBRANCH", ins=[vn("dummy"), vn("v_cond")], addr="1008"),
        op(3, "INT_SUB", out="v_len", ins=[vn("v_res"), vn(subtrahend)], addr="2000"),
    ]
    if not null_check:
        # drop the null compare + cbranch; diff sits in the entry block
        ops = [
            op(0, "CALL", out="v_res", ins=[vn("tgt"), vn("v_hay"), const(0x22)], addr="1000"),
            op(1, "INT_SUB", out="v_len", ins=[vn("v_res"), vn(subtrahend)], addr="2000"),
        ]
        blocks = [blk(0, [], [], [0, 1], start="1000")]
    else:
        # INT_EQUAL: not-null is the FALSE edge (block 1); INT_NOTEQUAL: TRUE (block 2)
        ok_block = 2 if not eq_check else 1
        other = 1 if not eq_check else 2
        # succ is [false_edge, true_edge]: for NOTEQUAL the not-null ok-block is
        # the true edge; for EQUAL it is the false edge.
        succ0 = [other, ok_block] if not eq_check else [ok_block, other]
        blocks = [
            blk(0, [], succ0, [0, 1, 2], start="1000"),
            blk(other, [0], [], [], start="1800"),
            blk(ok_block, [0], [], [3], start="2000"),
        ]
    cs = [(0, search, [vn("v_hay"), const(0x22)])]
    func = mkfunc(ops=ops, blocks=blocks, calls=calls(cs))
    return func


def test_strchr_diff_null_checked_is_nonneg():
    func = _build()
    dom = Dominators(func)
    gblk = func.block_of_seq.get(func.def_op("v_len")["seq"])
    assert pointer_diff_nonneg(func, "v_len", dom, gblk) is True


def test_no_null_check_not_suppressed():
    func = _build(null_check=False)
    dom = Dominators(func)
    gblk = func.block_of_seq.get(func.def_op("v_len")["seq"])
    # NULL not excluded -> could be NULL - h (negative) -> real bug, keep it.
    assert pointer_diff_nonneg(func, "v_len", dom, gblk) is False


def test_eq_null_check_uses_false_edge():
    func = _build(eq_check=True)
    dom = Dominators(func)
    gblk = func.block_of_seq.get(func.def_op("v_len")["seq"])
    assert pointer_diff_nonneg(func, "v_len", dom, gblk) is True


def test_non_search_call_not_suppressed():
    func = _build(search="get_thing")
    dom = Dominators(func)
    gblk = func.block_of_seq.get(func.def_op("v_len")["seq"])
    assert pointer_diff_nonneg(func, "v_len", dom, gblk) is False


def test_subtrahend_not_haystack_not_suppressed():
    # strchr(h) - other  (other != haystack): difference may be negative even
    # when non-NULL, so it must not be proven non-negative.
    func = _build(subtrahend="v_other")
    dom = Dominators(func)
    gblk = func.block_of_seq.get(func.def_op("v_len")["seq"])
    assert pointer_diff_nonneg(func, "v_len", dom, gblk) is False


def test_dom_none_is_false():
    func = _build()
    gblk = func.block_of_seq.get(func.def_op("v_len")["seq"])
    assert pointer_diff_nonneg(func, "v_len", None, gblk) is False


def test_length_operand_bound_wires_ptrdiff():
    # length_operand_bound returns a non-negative ceiling (top bit 0) for the
    # search-diff length only when dom is supplied.
    func = _build()
    dom = Dominators(func)
    cmp_op = op(9, "INT_SLESS", out="v_c", ins=[const(100), vn("v_len")], addr="2000")
    # cmp at seq 9 must map to the guard block (the INT_SUB block)
    func.block_of_seq[9] = func.block_of_seq.get(3)
    width = 32
    assert length_operand_bound(func, cmp_op, 1, width, dom) == (1 << (width - 1)) - 1
    # without dom: no tightening
    assert length_operand_bound(func, cmp_op, 1, width) is None
