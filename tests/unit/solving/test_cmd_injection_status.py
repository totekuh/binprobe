"""Unit tests for cmd-injection chain-liveness status labeling and templates."""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

import binprobe.pcode.solving.chain_liveness as chain_liveness
from binprobe.pcode.solving.cmd_injection import check_cmd_injection


def _param_vn(name, reg="a0:4"):
    return {
        "vn": name,
        "highvar": name,
        "size": 4,
        "type": "char *",
        "storage": {
            "kind": "register",
            "description": reg,
            "register": reg.split(":")[0],
            "stack_offset": None,
        },
    }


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


class TestChainLivenessStatusLabeling:
    """z3_status must be honest: only a real Z3 SAT proof is labelled "sat"."""

    def _partial_overwrite_func(self):
        # 1-byte STORE at offset 0, taint cap 128 → Z3 proves bytes survive.
        return mkfunc(
            ops=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "STORE", ins=[const(0), vn("vbuf"), const(0x2F, 1)]),
                op(2, "CALL", addr="2000"),
            ],
            calls=_calls(
                [
                    (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                    (2, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf"), _param_vn("vtaint", "a1:4")],
        )

    def test_proven_live_labeled_sat(self):
        cands = check_cmd_injection(self._partial_overwrite_func())
        assert len(cands) == 1
        assert cands[0]["z3_status"] == "sat"

    def test_timeout_not_labeled_sat(self, monkeypatch):
        monkeypatch.setattr(
            chain_liveness,
            "classify_chain_liveness",
            lambda *a, **k: chain_liveness.ChainResult.CONSERVATIVE,
        )
        cands = check_cmd_injection(self._partial_overwrite_func())
        assert len(cands) == 1
        assert cands[0]["z3_status"] != "sat"
        assert cands[0]["z3_status"] == "not_applicable"

    def test_trivial_no_writes_not_labeled_sat(self):
        # snprintf writer, no intervening writes → trivially live, not proven.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            calls=_calls(
                [
                    (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                    (1, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf"), _param_vn("vtaint", "a1:4")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0]["z3_status"] == "not_applicable"


def _svn(name, string_value, size=4):
    """Varnode ref with string_value (ghidra-decomp schema 10)."""
    return {"vn": name, "size": size, "string_value": string_value}


class TestCmdTemplates:
    def test_snprintf_string_value_extracted(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            calls=_calls(
                [
                    (
                        0,
                        "snprintf",
                        [vn("vbuf"), const(256), _svn("vfmt", "cmd %s"), vn("vtaint")],
                    ),
                    (1, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf"), _param_vn("vtaint", "a1:4")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0].cmd_templates == ["cmd %s"]

    def test_multiple_writers_collect_all(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="v0", addr="1000"),
                op(1, "CALL", out="v1", addr="1001"),
                op(2, "CALL", addr="2000"),
            ],
            calls=_calls(
                [
                    (0, "snprintf", [vn("vbuf"), const(256), _svn("vf1", "hello ")]),
                    (
                        1,
                        "snprintf",
                        [vn("vbuf"), const(256), _svn("vf2", "world %s"), vn("vtaint")],
                    ),
                    (2, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf"), _param_vn("vtaint", "a1:4")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0].cmd_templates == ["hello ", "world %s"]

    def test_no_string_value_gives_none(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            calls=_calls(
                [
                    (0, "snprintf", [vn("vbuf"), const(256), vn("vfmt"), vn("vtaint")]),
                    (1, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf"), _param_vn("vtaint", "a1:4")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0].cmd_templates is None

    def test_sprintf_format_at_arg1(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vsp", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            calls=_calls(
                [
                    (0, "sprintf", [vn("vbuf"), _svn("vfmt", "ls %s"), vn("vtaint")]),
                    (1, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf"), _param_vn("vtaint", "a1:4")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0].cmd_templates == ["ls %s"]
