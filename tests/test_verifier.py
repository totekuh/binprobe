"""Unit tests for the Z3 verifier module."""

import pytest

from sem_boundcheck.verifier import (
    verify_all,
    verify_candidate,
    verify_multi_write,
    verify_single_write,
)


class TestVerifySingleWrite:
    def test_overflow_possible(self):
        result = verify_single_write(0x800, 0x92a)
        assert result is not None
        assert result["status"] == "sat"
        assert result["overflow_bytes"] > 0
        assert result["data_size"] > 0x800
        assert result["data_size"] <= 0x92a

    def test_no_overflow_when_equal(self):
        result = verify_single_write(0x800, 0x800)
        assert result is None

    def test_no_overflow_when_guard_smaller(self):
        result = verify_single_write(0x1000, 0x800)
        assert result is None

    def test_large_gap(self):
        result = verify_single_write(31, 65535)
        assert result is not None
        assert result["overflow_bytes"] > 0


class TestVerifyMultiWrite:
    def test_multi_write_overflow(self):
        result = verify_multi_write(0x800, 0x92a)
        assert result is not None
        assert result["status"] == "sat"
        assert result["n_writes"] >= 2
        assert sum(result["write_sizes"]) > 0x800
        assert sum(result["write_sizes"]) <= 0x92a

    def test_no_multi_write_when_equal(self):
        result = verify_multi_write(0x800, 0x800)
        assert result is None


class TestVerifyCandidate:
    def test_cve_2026_79062(self):
        candidate = {
            "function": "RTMPDeFragmentDataFrame",
            "alloc_size": 0x800,
            "guard_const": 0x92a,
        }
        result = verify_candidate(candidate)
        assert result["status"] == "sat"
        assert result["gap"] == 0x92a - 0x800
        assert result["overflow_bytes"] > 0

    def test_no_gap(self):
        candidate = {
            "function": "safe_func",
            "alloc_size": 0x1000,
            "guard_const": 0x800,
        }
        result = verify_candidate(candidate)
        assert result["status"] == "no_gap"

    def test_gap_298_bytes(self):
        candidate = {
            "function": "RTMPDeFragmentDataFrame",
            "alloc_size": 0x800,
            "guard_const": 0x92a,
        }
        result = verify_candidate(candidate)
        assert result["gap"] == 298


class TestVerifyAll:
    def test_separates_confirmed_and_unconfirmed(self):
        candidates = [
            {"function": "vuln", "alloc_size": 0x800, "alloc_hex": "0x800",
             "guard_const": 0x92a, "guard_hex": "0x92a", "gap": 298},
            {"function": "safe", "alloc_size": 0x1000, "alloc_hex": "0x1000",
             "guard_const": 0x800, "guard_hex": "0x800", "gap": -2048},
        ]
        results = verify_all(candidates)
        assert results["summary"]["confirmed_overflows"] == 1
        assert results["summary"]["unconfirmed"] == 1
        assert results["confirmed"][0]["function"] == "vuln"
        assert results["unconfirmed"][0]["function"] == "safe"

    def test_empty_candidates(self):
        results = verify_all([])
        assert results["summary"]["total_candidates"] == 0
        assert results["summary"]["confirmed_overflows"] == 0
        assert results["confirmed"] == []
