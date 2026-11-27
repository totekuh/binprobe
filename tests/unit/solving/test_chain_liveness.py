"""Unit tests for Z3 chain liveness validation."""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.solving.chain_liveness import check_chain_liveness


def _stack_vn(name, offset=-128):
    return {
        "vn": name,
        "highvar": name,
        "size": 4,
        "type": "char *",
        "storage": {
            "kind": "register",
            "description": "sp:4",
            "register": "sp",
            "stack_offset": offset,
        },
    }


def _make_func(ops_list, calls_list, varnodes=None):
    return mkfunc(ops=ops_list, calls=_calls(calls_list), varnodes=varnodes or [])


class TestChainLiveness:
    def test_no_intervening_writes(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 1, "vbuf", 128) is True

    def test_full_memset_kills_chain(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vbuf"), const(0), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is False

    def test_partial_store_survives(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "STORE", ins=[const(0), vn("vbuf"), const(0x2F, 1)]),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_second_sprintf_kills(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp1", addr="1000"),
                op(1, "CALL", out="vsnp2", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "snprintf", [vn("vbuf"), const(128), vn("vfmt2"), const(0x4000)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is False

    def test_different_buffer_ignored(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vother"), const(0), const(256)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[
                _stack_vn("vbuf", offset=-128),
                _stack_vn("vother", offset=-384),
            ],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_store_outside_taint_range(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(
                    1,
                    "STORE",
                    ins=[const(0), vn("vfar"), const(0xFF, 1)],
                ),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(64), vn("vfmt"), vn("vtaint")]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        # vfar has a different base from vbuf, so store is ignored
        assert check_chain_liveness(f, 0, 2, "vbuf", 64) is True
