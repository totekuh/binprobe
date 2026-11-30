"""Unit tests for _const_fold in alloc_map — INT_SUB with two constants.

Bug 8.8e: INT_SUB(c1, c2) folded to -(c1 + c2) instead of c1 - c2.  These
tests cover the fix and regression-guard INT_ADD.
"""

import json

from _pcode_builders import const, func_dict, mkfunc, op, vn

from binprobe.pcode.analysis.alloc_map import (
    FieldCap,
    _const_fold,
    resolve_variable_cap,
)
from binprobe.pcode.analysis.dataflow import backward_slice


def _write_pcode(tmp_path, addr, name, **kw):
    d = tmp_path / "functions"
    d.mkdir(exist_ok=True)
    path = d / f"{addr}_{name}.pcode.json"
    path.write_text(json.dumps(func_dict(name, entry=addr, **kw)))
    return path


def _cap(size_vn, addr="00001000"):
    return FieldCap(
        size=None,
        detail="alloc(var) @f [config-backed]",
        size_vn=size_vn,
        function="f",
        function_addr=addr,
        base_type=None,
    )


class TestIntSubTwoConstants:
    """INT_SUB with two inline constants must compute c1 - c2."""

    def test_basic(self, tmp_path):
        """INT_SUB(0x1000, 0x10) -> 0xff0."""
        ops = [op(0, "INT_SUB", out="vsize", ins=[const(0x1000), const(0x10)])]
        _write_pcode(tmp_path, "00001000", "f", ops=ops)
        assert resolve_variable_cap(tmp_path, _cap("vsize")) == 0xFF0

    def test_larger_values(self, tmp_path):
        """INT_SUB(0x2000, 0x100) -> 0x1f00."""
        ops = [op(0, "INT_SUB", out="vsize", ins=[const(0x2000), const(0x100)])]
        _write_pcode(tmp_path, "00001000", "f", ops=ops)
        assert resolve_variable_cap(tmp_path, _cap("vsize")) == 0x1F00

    def test_int_add_no_regression(self, tmp_path):
        """INT_ADD(0x100, 0x200) -> 0x300 (unchanged)."""
        ops = [op(0, "INT_ADD", out="vsize", ins=[const(0x100), const(0x200)])]
        _write_pcode(tmp_path, "00001000", "f", ops=ops)
        assert resolve_variable_cap(tmp_path, _cap("vsize")) == 0x300

    def test_result_zero(self):
        """INT_SUB(0x100, 0x100) -> 0 (via _const_fold; resolve rejects 0)."""
        ops = [op(0, "INT_SUB", out="vsize", ins=[const(0x100), const(0x100)])]
        func = mkfunc(ops=ops)
        in_slice, _ = backward_slice(func, "vsize")
        result = _const_fold(func, "vsize", in_slice, {})
        assert result == 0

    def test_nested_add_sub(self, tmp_path):
        """INT_ADD(0x2000, INT_SUB(0x1000, 0x10)) -> 0x2ff0."""
        ops = [
            op(0, "INT_SUB", out="vsub", ins=[const(0x1000), const(0x10)]),
            op(1, "INT_ADD", out="vsize", ins=[vn("vsub"), const(0x2000)]),
        ]
        _write_pcode(tmp_path, "00001000", "f", ops=ops)
        assert resolve_variable_cap(tmp_path, _cap("vsize")) == 0x2FF0
