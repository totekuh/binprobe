"""Tests for caller_arg_constants — interprocedural constant recovery."""

from _pcode_builders import mkfunc, op, vn

from binprobe.pcode.analysis.callers import caller_arg_constants


class TestCallerArgConstants:
    def test_returns_none_without_caller_ctx(self):
        f = mkfunc(ops=[op(0, "COPY", out="v0", ins=[vn("param_1")])])
        assert caller_arg_constants(f, "param_1", None) is None

    def test_returns_none_without_callgraph(self):
        f = mkfunc(ops=[op(0, "COPY", out="v0", ins=[vn("param_1")])])
        ctx = {"decomp_dir": "/tmp/fake"}
        assert caller_arg_constants(f, "param_1", ctx) is None

    def test_returns_none_for_non_param(self):
        f = mkfunc(ops=[op(0, "LOAD", out="v_load", ins=[vn("addr")])])
        ctx = {"callgraph": {}, "decomp_dir": "/tmp/fake"}
        assert caller_arg_constants(f, "v_load", ctx) is None

    def test_returns_none_when_no_callers(self):
        f = mkfunc(ops=[op(0, "COPY", out="v0", ins=[vn("param_1")])])
        ctx = {"callgraph": {}, "decomp_dir": "/tmp/fake"}
        assert caller_arg_constants(f, "param_1", ctx) is None
