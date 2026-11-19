"""Unit tests for the verifier (candidate splitting + witness formatting).

The verifier no longer runs Z3 itself — the detector proves each overflow at
detection time (via ``pcode.solver``). The verifier splits candidates into
confirmed/unconfirmed based on the ``z3_status`` field and formats the witness
dict that CLI and SARIF consumers expect.
"""

from sem_boundcheck.verifier import verify_all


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
