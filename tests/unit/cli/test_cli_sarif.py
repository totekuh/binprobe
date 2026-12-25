"""Unit tests for CLI candidate filtering and SARIF serialization.

Pure-python: no Ghidra, Docker or binary. The filter helper and the SARIF
builder both operate on plain dicts, so they are exercised directly.
"""

import pytest

from binprobe.cli.scan import _apply_filters
from binprobe.sarif import (
    RULE_ID,
    RULE_ID_CMD_INJECTION,
    RULE_ID_READ_OOB,
    RULE_ID_UNGUARDED,
    to_sarif,
)


def _cand(function="f", confidence="high", gap=10):
    return {
        "function": function,
        "capacity_confidence": confidence,
        "gap": gap,
        "file": "x.pcode.json",
        "sink": "memcpy",
        "alloc_hex": "0x40",
        "alloc_size": 64,
        "guard_check": "INT_LESSEQUAL bound 0x80 <= capacity 0x40",
        "guard_hex": "0x80",
        "guard_const": 128,
        "alloc_call": "malloc(64) [direct]",
        "func_addr_hex": "0x1000",
    }


class TestApplyFilters:
    def test_no_filters_keeps_all(self):
        cands = [_cand("a"), _cand("b")]
        assert _apply_filters(cands, None, None) == cands

    def test_confidence_filter(self):
        cands = [_cand("a", "high"), _cand("b", "low")]
        out = _apply_filters(cands, "high", None)
        assert [c["function"] for c in out] == ["a"]

    def test_min_gap_filter(self):
        cands = [_cand("a", gap=5), _cand("b", gap=50)]
        out = _apply_filters(cands, None, 10)
        assert [c["function"] for c in out] == ["b"]

    def test_filters_combine(self):
        cands = [
            _cand("a", "high", 50),
            _cand("b", "low", 50),
            _cand("c", "high", 5),
        ]
        out = _apply_filters(cands, "high", 10)
        assert [c["function"] for c in out] == ["a"]


class TestToSarif:
    def _results(self):
        c = _cand("vuln")
        c["z3"] = {
            "status": "sat",
            "gap": 64,
            "data_size": 2080,
            "overflow_bytes": 32,
            "width_bits": 32,
            "signed_guard": False,
        }
        return {
            "confirmed": [c],
            "unconfirmed": [],
            "summary": {
                "total_candidates": 1,
                "confirmed_overflows": 1,
                "unconfirmed": 0,
            },
        }

    def test_top_level_shape(self):
        s = to_sarif(self._results())
        assert s["version"] == "2.1.0"
        assert "$schema" in s
        assert len(s["runs"]) == 1
        driver = s["runs"][0]["tool"]["driver"]
        assert driver["name"] == "binprobe"
        assert driver["rules"][0]["id"] == RULE_ID

    def test_one_result_per_confirmed(self):
        s = to_sarif(self._results())
        results = s["runs"][0]["results"]
        assert len(results) == 1
        r = results[0]
        assert r["ruleId"] == RULE_ID
        assert r["level"] == "error"
        assert "vuln" in r["message"]["text"]
        loc = r["locations"][0]
        assert loc["physicalLocation"]["artifactLocation"]["uri"] == "x.pcode.json"
        assert loc["logicalLocations"][0]["name"] == "vuln"
        assert r["properties"]["z3"]["data_size"] == 2080

    def test_unconfirmed_are_omitted(self):
        res = self._results()
        res["unconfirmed"] = [_cand("maybe")]
        s = to_sarif(res)
        assert len(s["runs"][0]["results"]) == 1

    def test_artifact_uri_points_at_binary_pcode_kept_in_properties(self):
        s = to_sarif(self._results(), artifact_uri="/path/to/driver.ko")
        r = s["runs"][0]["results"][0]
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
            "/path/to/driver.ko"
        )
        # the per-function pcode sidecar is retained for debugging
        assert r["properties"]["pcode_file"] == "x.pcode.json"

    def _unguarded_results(self):
        c = _cand("vuln_unguarded")
        c["guard_check"] = None
        c["guard_const"] = None
        c["guard_hex"] = None
        c["gap"] = None
        c["z3"] = {
            "status": "sat",
            "model": "unguarded_copy",
            "data_size": 65,
            "overflow_bytes": 1,
            "width_bits": 32,
            "signed_guard": False,
            "gap": None,
        }
        return {
            "confirmed": [c],
            "unconfirmed": [],
            "summary": {"total_candidates": 1, "confirmed_overflows": 1, "unconfirmed": 0},
        }

    def test_unguarded_copy_uses_own_rule_id(self):
        s = to_sarif(self._unguarded_results())
        r = s["runs"][0]["results"][0]
        assert r["ruleId"] == RULE_ID_UNGUARDED

    def test_wrong_bound_keeps_original_rule_id(self):
        res = self._results()
        res["confirmed"][0]["z3"]["model"] = "single_write"
        s = to_sarif(res)
        assert s["runs"][0]["results"][0]["ruleId"] == RULE_ID

    def test_all_rules_in_driver(self):
        s = to_sarif(self._results())
        rule_ids = {r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]}
        from binprobe.sarif import (
            RULE_ID_INT_OVERFLOW,
            RULE_ID_LOOP_COPY,
        )

        assert rule_ids == {
            RULE_ID,
            RULE_ID_UNGUARDED,
            RULE_ID_READ_OOB,
            RULE_ID_CMD_INJECTION,
            RULE_ID_INT_OVERFLOW,
            RULE_ID_LOOP_COPY,
        }

    def test_cwe_taxonomy_present(self):
        s = to_sarif(self._results())
        taxonomies = s["runs"][0]["taxonomies"]
        assert len(taxonomies) == 1
        assert taxonomies[0]["name"] == "CWE"
        taxa_ids = {t["id"] for t in taxonomies[0]["taxa"]}
        assert "787" in taxa_ids
        assert "120" in taxa_ids
        assert "125" in taxa_ids
        assert "78" in taxa_ids

    def _read_oob_results(self):
        c = _cand("vuln_memcmp")
        c["sink"] = "memcmp"
        c["z3"] = {
            "status": "sat",
            "model": "single_write",
            "data_size": 128,
            "overflow_bytes": 64,
            "width_bits": 32,
            "signed_guard": False,
            "gap": 64,
        }
        return {
            "confirmed": [c],
            "unconfirmed": [],
            "summary": {"total_candidates": 1, "confirmed_overflows": 1, "unconfirmed": 0},
        }

    def test_read_oob_sink_uses_read_oob_rule(self):
        s = to_sarif(self._read_oob_results())
        r = s["runs"][0]["results"][0]
        assert r["ruleId"] == RULE_ID_READ_OOB

    def test_write_sink_uses_read_oob_rule(self):
        c = _cand("vuln_write")
        c["sink"] = "write"
        c["z3"] = {
            "status": "sat",
            "model": "single_write",
            "data_size": 128,
            "overflow_bytes": 64,
            "width_bits": 32,
            "signed_guard": False,
            "gap": 64,
        }
        res = {
            "confirmed": [c],
            "unconfirmed": [],
            "summary": {"total_candidates": 1, "confirmed_overflows": 1, "unconfirmed": 0},
        }
        s = to_sarif(res)
        assert s["runs"][0]["results"][0]["ruleId"] == RULE_ID_READ_OOB

    def test_cwe_relationship_on_rules(self):
        s = to_sarif(self._results())
        rules = s["runs"][0]["tool"]["driver"]["rules"]
        for rule in rules:
            assert "relationships" in rule
            rel = rule["relationships"][0]
            assert rel["target"]["toolComponent"]["name"] == "CWE"
            assert rel["kinds"] == ["superset"]

    def test_unguarded_message_says_unbounded(self):
        s = to_sarif(self._unguarded_results())
        msg = s["runs"][0]["results"][0]["message"]["text"]
        assert "passes guard" not in msg
        assert "unbounded" in msg

    def test_guarded_message_says_passes_guard(self):
        s = to_sarif(self._results())
        msg = s["runs"][0]["results"][0]["message"]["text"]
        assert "passes guard" in msg
        assert "unbounded" not in msg

    def test_base_candidate_keys_match_dataclass(self):
        from binprobe.pcode.candidate import Candidate
        from binprobe.pcode.solving.helpers import base_candidate
        from tests.unit._pcode_builders import mkfunc

        func = mkfunc(ops=[], blocks=[])
        dict_keys = set(base_candidate(func).keys())
        class_fields = Candidate.all_field_names()
        unregistered = dict_keys - class_fields
        assert not unregistered, f"base_candidate keys not in Candidate: {unregistered}"

    def test_sarif_covers_all_candidate_fields(self):
        from binprobe.pcode.candidate import Candidate
        from binprobe.sarif import _PROPERTY_KEYS, _SARIF_INTERNAL

        expected = (Candidate.all_field_names() - _SARIF_INTERNAL) | frozenset({"z3"})
        missing = expected - _PROPERTY_KEYS
        assert not missing, f"Candidate fields not in SARIF _PROPERTY_KEYS: {missing}"
        extra = _PROPERTY_KEYS - expected
        assert not extra, f"SARIF _PROPERTY_KEYS has keys not in Candidate: {extra}"

    def test_undeclared_field_raises(self):
        from binprobe.pcode.candidate import Candidate

        c = Candidate()
        with pytest.raises(AttributeError):
            c.undeclared_field = "oops"
