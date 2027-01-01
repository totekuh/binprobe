"""Unit tests for the verifier (candidate splitting + witness formatting).

The verifier no longer runs Z3 itself — the detector proves each overflow at
detection time (via ``pcode.solver``). The verifier splits candidates into
confirmed/unconfirmed based on the ``z3_status`` field and formats the witness
dict that CLI and SARIF consumers expect.
"""

from binprobe.verifier import verify_all


def _cand(z3_status="sat", z3_witness=None, **extra):
    """Build a candidate dict with the fields the verifier reads."""
    c = {
        "function": "f",
        "alloc_size": 0x800,
        "guard_const": 0x92A,
        "width_bits": 32,
        "signed": False,
        "inclusive": True,
        "z3_status": z3_status,
        "z3_witness": z3_witness,
    }
    c.update(extra)
    return c


class TestVerifyAll:
    def test_confirmed_candidate_has_z3_sat(self):
        c = _cand(z3_witness=2080)
        results = verify_all([c])
        assert results["summary"]["confirmed_overflows"] == 1
        entry = results["confirmed"][0]
        assert entry["z3"]["status"] == "sat"
        assert entry["z3"]["data_size"] == 2080
        assert entry["z3"]["overflow_bytes"] == 2080 - 0x800
        assert entry["z3"]["gap"] == 0x92A - 0x800

    def test_unconfirmed_when_no_witness(self):
        # A candidate without a witness (shouldn't happen in practice, but
        # the verifier must handle it cleanly).
        c = _cand(z3_status="unsat", z3_witness=None)
        results = verify_all([c])
        assert results["summary"]["unconfirmed"] == 1
        assert results["unconfirmed"][0]["z3"]["status"] == "unsat"

    def test_separates_confirmed_and_unconfirmed(self):
        candidates = [
            _cand(function="vuln", z3_witness=2080),
            _cand(
                function="safe",
                alloc_size=0x1000,
                guard_const=0x800,
                z3_status="unsat",
                z3_witness=None,
            ),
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

    def test_signed_guard_witness_format(self):
        # A signed guard might produce a large unsigned witness (wrap).
        c = _cand(signed=True, z3_witness=0xFFFFFFFF)
        results = verify_all([c])
        entry = results["confirmed"][0]
        assert entry["z3"]["signed_guard"] is True
        assert entry["z3"]["data_size"] == 0xFFFFFFFF


class TestUnguardedCopyVerifier:
    """The z3_status == "not_applicable" path (unguarded copies)."""

    def test_not_applicable_is_confirmed(self):
        c = _cand(z3_status="not_applicable", z3_witness=None, guard_const=None)
        results = verify_all([c])
        assert results["summary"]["confirmed_overflows"] == 1
        assert results["summary"]["unconfirmed"] == 0
        assert results["confirmed"][0]["z3"]["status"] == "sat"

    def test_not_applicable_witness_format(self):
        c = _cand(z3_status="not_applicable", z3_witness=None, guard_const=None)
        results = verify_all([c])
        z3 = results["confirmed"][0]["z3"]
        assert z3["model"] == "unguarded_copy"
        assert z3["data_size"] == 0x801
        assert z3["data_size_hex"] == "0x801"
        assert z3["overflow_bytes"] == 1
        assert z3["width_bits"] == 32
        assert z3["signed_guard"] is False
        assert z3["gap"] is None

    def test_not_applicable_different_capacity(self):
        c = _cand(z3_status="not_applicable", z3_witness=None, guard_const=None, alloc_size=256)
        results = verify_all([c])
        z3 = results["confirmed"][0]["z3"]
        assert z3["data_size"] == 257
        assert z3["data_size_hex"] == "0x101"

    def test_not_applicable_mixed_with_sat(self):
        candidates = [
            _cand(
                function="unguarded", z3_status="not_applicable", z3_witness=None, guard_const=None
            ),
            _cand(function="wrong_bound", z3_witness=2080),
        ]
        results = verify_all(candidates)
        assert results["summary"]["confirmed_overflows"] == 2
        assert results["summary"]["unconfirmed"] == 0
        funcs = {e["function"] for e in results["confirmed"]}
        assert funcs == {"unguarded", "wrong_bound"}

    def test_not_applicable_mixed_with_unsat(self):
        candidates = [
            _cand(
                function="unguarded", z3_status="not_applicable", z3_witness=None, guard_const=None
            ),
            _cand(function="safe", z3_status="unsat", z3_witness=None),
        ]
        results = verify_all(candidates)
        assert results["summary"]["confirmed_overflows"] == 1
        assert results["summary"]["unconfirmed"] == 1
        assert results["confirmed"][0]["function"] == "unguarded"
        assert results["unconfirmed"][0]["function"] == "safe"

    def test_not_applicable_ignores_guard_const(self):
        with_gc = _cand(z3_status="not_applicable", z3_witness=None, guard_const=0x92A)
        without_gc = _cand(z3_status="not_applicable", z3_witness=None, guard_const=None)
        r1 = verify_all([with_gc])["confirmed"][0]["z3"]
        r2 = verify_all([without_gc])["confirmed"][0]["z3"]
        assert r1 == r2

    def test_unguarded_no_capacity_evidence_not_confirmed(self):
        c = _cand(
            z3_status="not_applicable",
            z3_witness=None,
            guard_const=None,
            alloc_size=0,
            capacity_source="unknown",
        )
        results = verify_all([c])
        assert results["summary"]["confirmed_overflows"] == 0
        assert results["summary"]["unconfirmed"] == 1

    def test_unguarded_with_capacity_still_confirmed(self):
        c = _cand(
            z3_status="not_applicable",
            z3_witness=None,
            guard_const=None,
            alloc_size=128,
            capacity_source="heap",
        )
        results = verify_all([c])
        assert results["summary"]["confirmed_overflows"] == 1

    def test_unguarded_zero_alloc_known_source_still_confirmed(self):
        c = _cand(
            z3_status="not_applicable",
            z3_witness=None,
            guard_const=None,
            alloc_size=0,
            capacity_source="stack",
        )
        results = verify_all([c])
        assert results["summary"]["confirmed_overflows"] == 1


class TestIntOverflowVerifier:
    """The guard_type == "int_overflow" path."""

    def _int_overflow_cand(self, **extra):
        """Build an int-overflow candidate."""
        c = _cand(
            z3_status="sat",
            z3_witness=0x20000001,
            guard_type="int_overflow",
            guard_const=None,
            alloc_size=1,
        )
        c.update(extra)
        return c

    def test_int_overflow_confirmed(self):
        c = self._int_overflow_cand()
        results = verify_all([c])
        assert results["summary"]["confirmed_overflows"] == 1
        entry = results["confirmed"][0]
        assert entry["z3"]["status"] == "sat"
        assert entry["z3"]["model"] == "int_overflow"

    def test_min_trigger_in_z3_subdict(self):
        """min_trigger_value from candidate propagates into the z3 sub-dict."""
        c = self._int_overflow_cand(min_trigger_value=0x20000001)
        results = verify_all([c])
        entry = results["confirmed"][0]
        assert entry["z3"]["min_trigger_value"] == 0x20000001

    def test_min_trigger_at_top_level(self):
        """min_trigger_value also survives at the top level of the entry."""
        c = self._int_overflow_cand(min_trigger_value=0x20000001)
        results = verify_all([c])
        entry = results["confirmed"][0]
        assert entry["min_trigger_value"] == 0x20000001

    def test_no_min_trigger_when_absent(self):
        """Both-variable overflow: no min_trigger_value in candidate or z3."""
        c = self._int_overflow_cand()
        # Explicitly no min_trigger_value (both-variable case)
        assert "min_trigger_value" not in c
        results = verify_all([c])
        entry = results["confirmed"][0]
        assert "min_trigger_value" not in entry
        assert "min_trigger_value" not in entry["z3"]

    def test_min_trigger_json_serializable(self):
        """min_trigger_value must survive json.dump without default=str."""
        import json

        c = self._int_overflow_cand(min_trigger_value=0x20000001)
        results = verify_all([c])
        # This would raise TypeError if any value isn't serializable.
        serialized = json.dumps(results)
        loaded = json.loads(serialized)
        confirmed = loaded["confirmed"][0]
        assert confirmed["min_trigger_value"] == 0x20000001
        assert confirmed["z3"]["min_trigger_value"] == 0x20000001


class TestOtherCheckersNoMinTrigger:
    """Guard-mismatch and unguarded candidates must not get min_trigger_value."""

    def test_guard_mismatch_no_min_trigger_in_z3(self):
        c = _cand(z3_witness=2080)
        results = verify_all([c])
        z3 = results["confirmed"][0]["z3"]
        assert "min_trigger_value" not in z3

    def test_unguarded_no_min_trigger_in_z3(self):
        c = _cand(z3_status="not_applicable", z3_witness=None, guard_const=None)
        results = verify_all([c])
        z3 = results["confirmed"][0]["z3"]
        assert "min_trigger_value" not in z3

    def test_cmd_injection_no_min_trigger_in_z3(self):
        c = _cand(
            z3_status="sat",
            z3_witness=None,
            guard_type="cmd_injection",
            guard_const=None,
        )
        results = verify_all([c])
        z3 = results["confirmed"][0]["z3"]
        assert "min_trigger_value" not in z3

    def test_cmd_injection_not_applicable_still_confirmed(self):
        c = _cand(
            z3_status="not_applicable",
            z3_witness=None,
            guard_type="cmd_injection",
            guard_const=None,
        )
        results = verify_all([c])
        assert len(results["confirmed"]) == 1
        z3 = results["confirmed"][0]["z3"]
        assert z3["model"] == "cmd_injection"
        assert z3["status"] == "sat"
