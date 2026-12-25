"""Shared fixture builders for integer overflow checker tests."""

from _pcode_builders import blk, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

COUNT_VN = {
    "vn": "v_count",
    "highvar": "param_1",
    "size": 4,
    "storage": {"description": "a0:4", "kind": "register"},
}
SRC_VN = {
    "vn": "v_src",
    "highvar": "param_2",
    "size": 4,
    "storage": {"description": "a1:4", "kind": "register"},
}
HEIGHT_VN = {
    "vn": "v_height",
    "highvar": "param_3",
    "size": 4,
    "storage": {"description": "a2:4", "kind": "register"},
}


def malloc_mult_func(const_factor=16, guard_const=None):
    """malloc(count * const_factor) with optional guard on count."""
    ops = [
        op(0, "INT_MULT", out="v_size", ins=[vn("v_count"), const(const_factor)]),
        op(1, "CALL", out="v_buf", addr="1000"),
    ]
    blocks_list = [blk(0, [], [], [0, 1], start="00001000")]

    if guard_const is not None:
        ops = [
            op(0, "INT_LESS", out="v_cmp", ins=[vn("v_count"), const(guard_const)]),
            op(1, "CBRANCH", ins=[vn("v_target"), vn("v_cmp")]),
            op(2, "INT_MULT", out="v_size", ins=[vn("v_count"), const(const_factor)]),
            op(3, "CALL", out="v_buf", addr="1000"),
            op(4, "COPY", out="v_ret", ins=[const(0)]),
        ]
        blocks_list = [
            blk(0, [], [2, 1], [0, 1], start="00001000"),
            blk(1, [0], [], [2, 3]),
            blk(2, [0], [], [4]),
        ]

    return mkfunc(
        ops=ops,
        blocks=blocks_list,
        calls=_calls([(1 if guard_const is None else 3, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN, SRC_VN],
    )


def kmalloc_mult_func(const_factor=16):
    return mkfunc(
        ops=[
            op(0, "INT_MULT", out="v_size", ins=[vn("v_count"), const(const_factor)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "kmalloc", [vn("v_size"), const(0xCC0)])]),
        varnodes=[COUNT_VN],
    )


def malloc_add_func(const_addend=1024):
    return mkfunc(
        ops=[
            op(0, "INT_ADD", out="v_size", ins=[vn("v_count"), const(const_addend)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN],
    )


def kcalloc_func(count_const=None, size_const=32):
    count_arg = const(count_const) if count_const is not None else vn("v_count")
    size_arg = const(size_const) if size_const is not None else vn("v_count")
    return mkfunc(
        ops=[op(0, "CALL", out="v_buf", addr="1000")],
        blocks=[blk(0, [], [], [0], start="00001000")],
        calls=_calls([(0, "kcalloc", [count_arg, size_arg, const(0)])]),
        varnodes=[COUNT_VN],
    )


def shift_func(shift_amount=4):
    return mkfunc(
        ops=[
            op(0, "INT_LEFT", out="v_size", ins=[vn("v_count"), const(shift_amount)]),
            op(1, "CALL", out="v_buf", addr="1000"),
        ],
        blocks=[blk(0, [], [], [0, 1], start="00001000")],
        calls=_calls([(1, "malloc", [vn("v_size")])]),
        varnodes=[COUNT_VN],
    )
