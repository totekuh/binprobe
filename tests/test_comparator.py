"""Unit tests for the comparator module."""

import json
import tempfile
from pathlib import Path

import pytest

from sem_boundcheck.comparator import (
    compare,
    extract_alloc_size,
    extract_comparison_constants,
    extract_guard_const,
    extract_raw_constants,
    function_from_path,
)


class TestExtractRawConstants:
    def test_hex(self):
        assert 0x800 in extract_raw_constants("alloc(0x800)")

    def test_hex_upper(self):
        assert 0x92A in extract_raw_constants("guard 0x92A")

    def test_decimal(self):
        assert 2048 in extract_raw_constants("size = 2048")

    def test_ignores_single_digit(self):
        assert extract_raw_constants("x + 1") == set()

    def test_multiple(self):
        result = extract_raw_constants("if (x <= 0x92a + 0x800)")
        assert 0x92a in result
        assert 0x800 in result


class TestExtractComparisonConstants:
    def test_filters_struct_field_offset(self):
        text = "field_0xe01c <= __n_00 + 0x92a"
        result = extract_comparison_constants(text)
        assert 0xe01c not in result
        assert 0x92a in result

    def test_filters_pointer_arithmetic(self):
        text = "*(int *)(param_1 + 0xe01c) <= 0x92a"
        result = extract_comparison_constants(text)
        assert 0xe01c not in result
        assert 0x92a in result

    def test_keeps_comparison_constant(self):
        text = "if (__n + accumulated <= overhead + 0x92a)"
        result = extract_comparison_constants(text)
        assert 0x92a in result

    def test_ghidra_cast_offset_filtered(self):
        text = "((_struct_param_1 *)param_1)->field_0xe01c <= __n_00 + 0x92a"
        result = extract_comparison_constants(text)
        assert 0xe01c not in result
        assert 0x92a in result


class TestExtractAllocSize:
    def test_from_message(self):
        finding = {"extra": {"message": "allocation: RTMP_AllocateFragPacketBuffer(0x800)"}}
        sizes = extract_alloc_size(finding)
        assert 0x800 in sizes

    def test_from_message_kmalloc(self):
        finding = {"extra": {"message": "allocation: kmalloc(0x100)"}}
        sizes = extract_alloc_size(finding)
        assert 0x100 in sizes

    def test_zero_filtered(self):
        finding = {"extra": {"message": "allocation: kmalloc(0)"}}
        sizes = extract_alloc_size(finding)
        assert 0 not in sizes


class TestExtractGuardConst:
    def test_from_message_with_field_offset(self):
        finding = {
            "extra": {
                "message": "bound_check: __n + ((_struct_param_1 *)param_1)->field_0xe01c <= __n_00 + 0x92a"
            }
        }
        consts = extract_guard_const(finding)
        assert 0x92a in consts
        assert 0xe01c not in consts

    def test_small_values_filtered(self):
        finding = {"extra": {"message": "bound_check: x < 3"}}
        consts = extract_guard_const(finding)
        assert 3 not in consts


class TestFunctionFromPath:
    def test_ghidra_decomp_format(self):
        assert function_from_path("funcs/00087514_402ecb59_RTMPDeFragmentDataFrame.c") == "RTMPDeFragmentDataFrame"

    def test_simple_name(self):
        assert function_from_path("funcs/my_function.c") == "my_function"

    def test_non_c_file(self):
        assert function_from_path("funcs/something.json") == "something.json"


class TestCompare:
    def _write_findings(self, tmp, name, findings):
        path = Path(tmp) / name
        with open(path, "w") as f:
            json.dump({"results": findings}, f)
        return path

    def _make_alloc_finding(self, func_name, size_hex):
        return {
            "path": f"functions/00000000_00000000_{func_name}.c",
            "start": {"line": 10},
            "extra": {"message": f"allocation: kmalloc({size_hex})"},
        }

    def _make_bound_finding(self, func_name, const_hex):
        return {
            "path": f"functions/00000000_00000000_{func_name}.c",
            "start": {"line": 20},
            "extra": {"message": f"bound_check: x <= {const_hex}"},
        }

    def test_mismatch_detected(self, tmp_path):
        alloc_path = self._write_findings(
            tmp_path, "alloc.json",
            [self._make_alloc_finding("vulnerable_func", "0x800")],
        )
        bounds_path = self._write_findings(
            tmp_path, "bounds.json",
            [self._make_bound_finding("vulnerable_func", "0x92a")],
        )
        candidates, n_alloc, n_bounds = compare(alloc_path, bounds_path)
        assert len(candidates) == 1
        assert candidates[0]["function"] == "vulnerable_func"
        assert candidates[0]["alloc_size"] == 0x800
        assert candidates[0]["guard_const"] == 0x92a
        assert candidates[0]["gap"] == 0x92a - 0x800

    def test_no_mismatch_when_guard_smaller(self, tmp_path):
        alloc_path = self._write_findings(
            tmp_path, "alloc.json",
            [self._make_alloc_finding("safe_func", "0x1000")],
        )
        bounds_path = self._write_findings(
            tmp_path, "bounds.json",
            [self._make_bound_finding("safe_func", "0x800")],
        )
        candidates, _, _ = compare(alloc_path, bounds_path)
        assert len(candidates) == 0

    def test_no_mismatch_different_functions(self, tmp_path):
        alloc_path = self._write_findings(
            tmp_path, "alloc.json",
            [self._make_alloc_finding("func_a", "0x800")],
        )
        bounds_path = self._write_findings(
            tmp_path, "bounds.json",
            [self._make_bound_finding("func_b", "0xfff")],
        )
        candidates, _, _ = compare(alloc_path, bounds_path)
        assert len(candidates) == 0

    def test_sorted_by_gap_descending(self, tmp_path):
        alloc_path = self._write_findings(
            tmp_path, "alloc.json",
            [
                self._make_alloc_finding("small_gap", "0x800"),
                self._make_alloc_finding("big_gap", "0x100"),
            ],
        )
        bounds_path = self._write_findings(
            tmp_path, "bounds.json",
            [
                self._make_bound_finding("small_gap", "0x900"),
                self._make_bound_finding("big_gap", "0xfff"),
            ],
        )
        candidates, _, _ = compare(alloc_path, bounds_path)
        assert len(candidates) == 2
        assert candidates[0]["function"] == "big_gap"
        assert candidates[1]["function"] == "small_gap"

    def test_deduplicates(self, tmp_path):
        alloc_path = self._write_findings(
            tmp_path, "alloc.json",
            [self._make_alloc_finding("func", "0x800")],
        )
        bounds_path = self._write_findings(
            tmp_path, "bounds.json",
            [
                self._make_bound_finding("func", "0x92a"),
                self._make_bound_finding("func", "0x92a"),
            ],
        )
        candidates, _, _ = compare(alloc_path, bounds_path)
        assert len(candidates) == 1
