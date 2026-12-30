"""Tests for pointer-slot capacity suppression via LOAD-crossing detection."""

from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.capacity import dest_crosses_load


class TestDestCrossesLoad:
    def test_ptrsub_direct_stack(self):
        """PTRSUB(sp, -48) → direct stack write, no LOAD."""
        f = mkfunc(ops=[op(0, "PTRSUB", out="dest", ins=[vn("sp"), const(-48)])])
        assert dest_crosses_load(f, "dest") is False

    def test_load_pointer_deref(self):
        """LOAD(PTRSUB(sp, -48)) → pointer dereference."""
        f = mkfunc(
            ops=[
                op(0, "PTRSUB", out="ptr", ins=[vn("sp"), const(-48)]),
                op(1, "LOAD", out="dest", ins=[const(0), vn("ptr")]),
            ]
        )
        assert dest_crosses_load(f, "dest") is True

    def test_cast_then_load(self):
        """CAST(LOAD(param)) → transparent + LOAD."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="loaded", ins=[const(0), vn("param")]),
                op(1, "CAST", out="dest", ins=[vn("loaded")]),
            ]
        )
        assert dest_crosses_load(f, "dest") is True

    def test_ptradd_after_load(self):
        """PTRADD(LOAD(param), offset, 1) → offset after deref."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="base", ins=[const(0), vn("param")]),
                op(1, "PTRADD", out="dest", ins=[vn("base"), const(16), const(1)]),
            ]
        )
        assert dest_crosses_load(f, "dest") is True

    def test_leaf_param_no_def(self):
        """Bare parameter (no def op) → False."""
        f = mkfunc(ops=[])
        assert dest_crosses_load(f, "param_1") is False

    def test_int_add_no_load(self):
        """INT_ADD(sp, -48) → no LOAD, direct computation."""
        f = mkfunc(ops=[op(0, "INT_ADD", out="dest", ins=[vn("sp"), const(-48)])])
        assert dest_crosses_load(f, "dest") is False

    def test_copy_of_ptrsub(self):
        """COPY(PTRSUB(sp, -48)) → transparent, no LOAD."""
        f = mkfunc(
            ops=[
                op(0, "PTRSUB", out="addr", ins=[vn("sp"), const(-48)]),
                op(1, "COPY", out="dest", ins=[vn("addr")]),
            ]
        )
        assert dest_crosses_load(f, "dest") is False

    def test_double_load(self):
        """LOAD(LOAD(param)) → double deref, still True."""
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="ptr", ins=[const(0), vn("param")]),
                op(1, "LOAD", out="dest", ins=[const(0), vn("ptr")]),
            ]
        )
        assert dest_crosses_load(f, "dest") is True

    def test_cycle_terminates(self):
        """COPY cycle → terminates, returns False."""
        f = mkfunc(
            ops=[
                op(0, "COPY", out="a", ins=[vn("b")]),
                op(1, "COPY", out="b", ins=[vn("a")]),
            ]
        )
        assert dest_crosses_load(f, "a") is False
