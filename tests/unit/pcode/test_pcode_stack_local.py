"""Unit tests for RSP-relative stack local capacity recovery.

x86-64 Ghidra emits stack locals with negative stack_offset and accesses them
as RSP + abs(stack_offset). These tests verify that capacity recovery matches
the resolved pointer offset against locals' stack_offsets to find the exact
local and its size.
"""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.capacity import (
    _is_stack_dest,
    _stack_local_capacity,
    recover_capacity,
)
from binprobe.pcode.analysis.sinks import find_sinks

_RSP = {
    "vn": "vrsp",
    "highvar": "UNNAMED",
    "storage": {"description": "RSP", "kind": "register", "register": "RSP"},
}

_ESP = {
    "vn": "vesp",
    "highvar": "UNNAMED",
    "storage": {"description": "ESP", "kind": "register", "register": "ESP"},
}


def _stack_func(offset, local_name, local_size, local_stack_offset, sp=_RSP):
    return mkfunc(
        ops=[
            op(0, "INT_ADD", out="vdest", ins=[vn(sp["vn"]), const(offset)]),
            op(1, "CALL", addr="1000"),
        ],
        calls=_calls([(1, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
        locals=[
            {
                "name": local_name,
                "size": local_size,
                "storage": {"kind": "stack", "stack_offset": local_stack_offset},
            }
        ],
        varnodes=[sp],
    )


class TestIsStackDest:
    def test_rsp_register_is_stack(self):
        f = _stack_func(200, "buf", 64, -200)
        assert _is_stack_dest(f, "vdest") is True

    def test_esp_register_is_stack(self):
        f = _stack_func(200, "buf", 64, -200, sp=_ESP)
        assert _is_stack_dest(f, "vdest") is True

    def test_non_sp_register_not_stack(self):
        rdi = {
            "vn": "vrdi",
            "highvar": "param_1",
            "storage": {"kind": "register", "register": "RDI"},
        }
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vdest", ins=[vn("vrdi"), const(100)]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[rdi],
        )
        assert _is_stack_dest(f, "vdest") is False


class TestStackLocalCapacity:
    def test_rsp_offset_matches_local(self):
        f = _stack_func(1304, "rhostname", 256, -1304)
        cap, detail = _stack_local_capacity(f, "vdest")
        assert cap == 256
        assert "rhostname" in detail

    def test_recover_capacity_medium_confidence(self):
        f = _stack_func(200, "buf", 64, -200)
        cap, src, conf, _ = recover_capacity(f, find_sinks(f)[0])
        assert (cap, src, conf) == (64, "stack", "medium")

    def test_no_match_returns_none(self):
        f = _stack_func(999, "buf", 64, -200)
        cap, detail = _stack_local_capacity(f, "vdest")
        assert cap is None and detail is None

    def test_multiple_locals_picks_matching(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vdest", ins=[vn("vrsp"), const(1304)]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            locals=[
                {
                    "name": "secret",
                    "size": 1024,
                    "storage": {"kind": "stack", "stack_offset": -1048},
                },
                {
                    "name": "rhostname",
                    "size": 256,
                    "storage": {"kind": "stack", "stack_offset": -1304},
                },
            ],
            varnodes=[_RSP],
        )
        cap, detail = _stack_local_capacity(f, "vdest")
        assert cap == 256
        assert "rhostname" in detail

    def test_esp_x86_works(self):
        f = _stack_func(100, "buf", 32, -100, sp=_ESP)
        cap, detail = _stack_local_capacity(f, "vdest")
        assert cap == 32

    def test_mips_unsigned_offset(self):
        """MIPS 32-bit: resolve_pointer gives 0xFFFFFF78 for stack_offset -136."""
        sp = {
            "vn": "vsp",
            "highvar": "UNNAMED",
            "storage": {"description": "sp", "kind": "register", "register": "sp"},
        }
        f = mkfunc(
            arch="MIPS:LE:32:default",
            ops=[
                op(0, "INT_ADD", out="vdest", ins=[vn("vsp"), const(0xFFFFFF78)]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            locals=[
                {
                    "name": "buf",
                    "size": 128,
                    "storage": {"kind": "stack", "stack_offset": -136},
                }
            ],
            varnodes=[sp],
        )
        cap, detail = _stack_local_capacity(f, "vdest")
        assert cap == 128
        assert "buf" in detail

    def test_arm_unsigned_offset(self):
        """ARM 32-bit: same unsigned folding as MIPS."""
        sp = {
            "vn": "vsp",
            "highvar": "UNNAMED",
            "storage": {"description": "sp", "kind": "register", "register": "sp"},
        }
        f = mkfunc(
            arch="ARM:LE:32:v8",
            ops=[
                op(0, "INT_ADD", out="vdest", ins=[vn("vsp"), const(0xFFFFFF78)]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            locals=[
                {
                    "name": "buf",
                    "size": 128,
                    "storage": {"kind": "stack", "stack_offset": -136},
                }
            ],
            varnodes=[sp],
        )
        cap, detail = _stack_local_capacity(f, "vdest")
        assert cap == 128
        assert "buf" in detail
