"""Unit tests for command injection provenance checker."""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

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


class TestCmdInjectionPositive:
    def test_system_param_origin(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "system", [vn("cmd")])]),
            varnodes=[_param_vn("cmd")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0]["sink"] == "system"
        assert cands[0]["guard_type"] == "cmd_injection"
        origins = cands[0]["cmd_origins"]
        assert any(o["type"] == "param" for o in origins)

    def test_system_recv_return(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vrecv", addr="2000"),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls(
                [
                    (0, "recv", [vn("vfd"), vn("vbuf"), vn("vn", 4), const(0)]),
                    (1, "system", [vn("vrecv")]),
                ]
            ),
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        origins = cands[0]["cmd_origins"]
        assert any(o["type"] == "call_return" and o["source"] == "recv" for o in origins)

    def test_system_load_origin(self):
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vglobal", ins=[const(433, 8), vn("vaddr")]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "system", [vn("vglobal")])]),
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        origins = cands[0]["cmd_origins"]
        assert any(o["type"] == "load" for o in origins)

    def test_popen_param(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "popen", [vn("cmd"), vn("mode")])]),
            varnodes=[_param_vn("cmd")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0]["sink"] == "popen"

    def test_deep_chain_recv_to_snprintf_to_system(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vrecv", addr="2000"),
                op(1, "CALL", out="vsnp", addr="3000"),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls(
                [
                    (0, "recv", [vn("vfd"), vn("vbuf"), vn("vn", 4), const(0)]),
                    (1, "snprintf", [vn("vcmd"), const(256), vn("vfmt"), vn("vrecv")]),
                    (2, "system", [vn("vsnp")]),
                ]
            ),
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        origins = cands[0]["cmd_origins"]
        source_names = {o["source"] for o in origins}
        assert "recv" in source_names or "snprintf" in source_names

    def test_multi_origin_param_and_load(self):
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vglobal", ins=[const(433, 8), vn("vaddr")]),
                op(1, "INT_ADD", out="vcmd", ins=[vn("vparam"), vn("vglobal")]),
                op(2, "CALL", addr="1000"),
            ],
            calls=_calls([(2, "system", [vn("vcmd")])]),
            varnodes=[_param_vn("vparam")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        origins = cands[0]["cmd_origins"]
        types = {o["type"] for o in origins}
        assert "param" in types
        assert "load" in types

    def test_execve_at_arg0(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "execve", [vn("cmd"), vn("argv"), vn("envp")])]),
            varnodes=[_param_vn("cmd")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0]["sink"] == "execve"


class TestCmdInjectionNegative:
    def test_system_constant_string(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "system", [const(0x4000)])]),
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 0

    def test_system_constant_through_copy(self):
        f = mkfunc(
            ops=[
                op(0, "COPY", out="vcmd", ins=[const(0x4000)]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "system", [vn("vcmd")])]),
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 0

    def test_system_constant_arithmetic(self):
        f = mkfunc(
            ops=[
                op(0, "INT_ADD", out="vcmd", ins=[const(0x4000), const(0x20)]),
                op(1, "CALL", addr="1000"),
            ],
            calls=_calls([(1, "system", [vn("vcmd")])]),
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 0

    def test_no_cmd_sinks(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "memcpy", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 0

    def test_dlopen_not_a_cmd_sink(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "dlopen", [vn("vpath"), const(1)])]),
            varnodes=[_param_vn("vpath")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 0

    def test_multiple_sinks_mixed(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            calls=_calls(
                [
                    (0, "system", [vn("vparam")]),
                    (1, "popen", [const(0x4000), vn("vmode")]),
                ]
            ),
            varnodes=[_param_vn("vparam")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 1
        assert cands[0]["sink"] == "system"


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


class TestChainLivenessIntegration:
    def test_chain_killed_no_finding(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls=_calls(
                [
                    (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                    (1, "memset", [vn("vbuf"), const(0), const(128)]),
                    (2, "system", [vn("vbuf")]),
                ]
            ),
            varnodes=[_stack_vn("vbuf"), _param_vn("vtaint", "a1:4")],
        )
        cands = check_cmd_injection(f)
        assert len(cands) == 0

    def test_chain_live_finding_kept(self):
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
        assert cands[0]["sink"] == "system"

    def test_chain_partial_overwrite_kept(self):
        f = mkfunc(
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
        cands = check_cmd_injection(f)
        assert len(cands) == 1


class TestCmdInjectionSarif:
    def test_candidate_has_required_fields(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "system", [vn("cmd")])]),
            varnodes=[_param_vn("cmd")],
        )
        cands = check_cmd_injection(f)
        c = cands[0]
        assert c["guard_type"] == "cmd_injection"
        assert c["z3_status"] == "not_applicable"
        assert "cmd_origins" in c
        assert c["capacity_source"] == "N/A"
        assert c["path_verified"] is True
