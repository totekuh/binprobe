"""End-to-end tests: pcode data-flow detection + Z3 verdict on real fixtures.

Fixtures are actual ``ghidra-decomp --pcode`` output from mt_wifi.ko. No semgrep
or angr is involved; detection is pure data-flow over the pcode JSON.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from sem_boundcheck.pcode import detect
from sem_boundcheck.verifier import verify_all

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FUNCTIONS_DIR = FIXTURES_DIR / "functions"
GOLDEN = (
    FUNCTIONS_DIR
    / "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.pcode.json"
)

pytestmark = pytest.mark.skipif(not GOLDEN.exists(), reason="pcode fixtures missing")


def _golden(candidates):
    for c in candidates:
        if c["function"] == "RTMPDeFragmentDataFrame":
            return c
    return None


class TestDetectPipeline:
    def test_recovers_golden_bug(self):
        candidates, _n_funcs, _n_sinks = detect(FUNCTIONS_DIR)
        c = _golden(candidates)
        assert c is not None
        assert c["alloc_size"] == 0x800
        assert c["guard_const"] == 0x92A
        assert c["gap"] == 298
        # Capacity is structurally linked to the allocation (not a heuristic pair).
        assert c["capacity_confidence"] == "high"
        assert c["capacity_source"] == "heap"

    def test_no_false_positives_on_corpus(self):
        candidates, _, _ = detect(FUNCTIONS_DIR)
        assert {c["function"] for c in candidates} == {"RTMPDeFragmentDataFrame"}

    def test_z3_confirms_golden(self):
        candidates, _, _ = detect(FUNCTIONS_DIR)
        results = verify_all(candidates)
        assert results["summary"]["confirmed_overflows"] == 1
        c = results["confirmed"][0]
        assert c["function"] == "RTMPDeFragmentDataFrame"
        assert c["z3"]["status"] == "sat"
        assert c["z3"]["overflow_bytes"] > 0


def _has_cli():
    return shutil.which("sem-boundcheck") is not None


@pytest.mark.skipif(not _has_cli(), reason="sem-boundcheck not installed on PATH")
class TestCLI:
    def test_cli_json_output_on_dir(self, tmp_path):
        out = tmp_path / "results"
        proc = subprocess.run(
            ["sem-boundcheck", str(FUNCTIONS_DIR), "-o", str(out), "--json-output"],
            check=False,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0
        # The JSON verdict is the last brace-delimited block on stdout.
        start = proc.stdout.index("{")
        data = json.loads(proc.stdout[start:])
        assert data["summary"]["confirmed_overflows"] == 1
        assert (out / "candidates.json").exists()
        assert (out / "verified.json").exists()
