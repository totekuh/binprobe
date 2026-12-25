"""Verify progress lines don't pollute structured (JSON/SARIF) stdout.

Bug 8.8f: per-candidate progress lines were sent to stdout unconditionally,
breaking JSON/SARIF parsers. Progress must go to stderr when --sarif or
--json-output is active.
"""

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import typer

from binprobe.cli.scan import run_scan


def _mock_candidate(name="vuln_func", gap=64):
    """Minimal confirmed overflow candidate with z3 witness."""
    return {
        "function": name,
        "file": "test.pcode.json",
        "sink": "memcpy",
        "alloc_hex": "0x40",
        "alloc_size": 64,
        "alloc_call": "malloc(64) [direct]",
        "guard_check": "INT_LESSEQUAL bound 0x80 <= capacity 0x40",
        "guard_hex": "0x80",
        "guard_const": 128,
        "guard_type": "wrong_bound",
        "capacity_confidence": "high",
        "gap": gap,
        "func_addr_hex": "0x1000",
        "width_bits": 32,
        "signed": False,
        "z3_status": "sat",
        "z3_witness": 128,
    }


def _verified_results(candidates):
    """Build a verify_all-style result from raw candidates."""
    confirmed = []
    for c in candidates:
        entry = {
            **c,
            "z3": {
                "status": "sat",
                "model": "single_write",
                "data_size": 128,
                "data_size_hex": "0x80",
                "overflow_bytes": 64,
                "width_bits": 32,
                "signed_guard": False,
                "gap": c.get("gap"),
            },
        }
        confirmed.append(entry)
    return {
        "confirmed": confirmed,
        "unconfirmed": [],
        "summary": {
            "total_candidates": len(candidates),
            "confirmed_overflows": len(candidates),
            "unconfirmed": 0,
        },
    }


def _run_scan_captured(tmp_path, *, json_out=False, sarif_out=False, candidates=None):
    """Run scan with mocked pipeline, capture stdout and stderr separately."""
    if candidates is None:
        candidates = [_mock_candidate()]
    decomp = tmp_path / "decomp"
    decomp.mkdir(exist_ok=True)
    target = tmp_path / "fake.ko"
    target.write_bytes(b"\x7fELF")
    results = _verified_results(candidates)

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    with (
        patch(
            "binprobe.cli.scan.ensure_decomp",
            return_value=(decomp, "abc123", True, 5),
        ),
        patch(
            "binprobe.cli.scan.detect",
            return_value=(candidates, 5, 10, []),
        ),
        patch(
            "binprobe.cli.scan.verify_all",
            return_value=results,
        ),
        patch(
            "binprobe.cli.scan.write_results",
            return_value=tmp_path / "results",
        ),
        redirect_stdout(stdout_buf),
        redirect_stderr(stderr_buf),
    ):
        exit_code = 0
        try:
            run_scan(
                target=str(target),
                output=None,
                json_out=json_out,
                sarif_out=sarif_out,
                force_decomp=False,
                confidence=None,
                min_gap=None,
                function=None,
                jobs=1,
            )
        except SystemExit as exc:
            exit_code = exc.code
        except typer.Exit as exc:
            exit_code = exc.exit_code

    return stdout_buf.getvalue(), stderr_buf.getvalue(), exit_code


class TestSarifOutputClean:
    """--sarif stdout must be valid JSON with no progress text mixed in."""

    def test_sarif_stdout_is_valid_json(self, tmp_path):
        stdout, _stderr, _rc = _run_scan_captured(tmp_path, sarif_out=True)
        parsed = json.loads(stdout)
        assert parsed["version"] == "2.1.0"
        assert "runs" in parsed

    def test_sarif_progress_on_stderr(self, tmp_path):
        _stdout, stderr, _rc = _run_scan_captured(tmp_path, sarif_out=True)
        assert "sat" in stderr
        assert "vuln_func" in stderr


class TestJsonOutputClean:
    """--json-output stdout must be valid JSON with no progress pollution."""

    def test_json_output_is_valid_json(self, tmp_path):
        stdout, _stderr, _rc = _run_scan_captured(tmp_path, json_out=True)
        parsed = json.loads(stdout)
        assert "confirmed" in parsed
        assert "summary" in parsed

    def test_json_progress_on_stderr(self, tmp_path):
        _stdout, stderr, _rc = _run_scan_captured(tmp_path, json_out=True)
        assert "sat" in stderr
        assert "vuln_func" in stderr


class TestPlainOutputProgress:
    """Without structured flags, progress goes to stdout (human mode)."""

    def test_progress_on_stdout(self, tmp_path):
        stdout, _stderr, _rc = _run_scan_captured(tmp_path)
        assert "vuln_func" in stdout
        assert "sat" in stdout

    def test_report_on_stdout(self, tmp_path):
        stdout, _stderr, _rc = _run_scan_captured(tmp_path)
        # human report contains candidate count line
        assert "candidates" in stdout

    def test_no_json_on_stdout(self, tmp_path):
        """Plain mode does not emit raw JSON object on stdout."""
        stdout, _stderr, _rc = _run_scan_captured(tmp_path)
        stripped = stdout.lstrip()
        assert not stripped.startswith("{")


class TestStderrGetsProgress:
    """Progress lines go to stderr when structured output is requested."""

    def test_multiple_candidates_all_on_stderr_sarif(self, tmp_path):
        cands = [_mock_candidate("func_a", 32), _mock_candidate("func_b", 64)]
        stdout, stderr, _rc = _run_scan_captured(tmp_path, sarif_out=True, candidates=cands)
        assert "func_a" in stderr
        assert "func_b" in stderr
        json.loads(stdout)

    def test_multiple_candidates_all_on_stderr_json(self, tmp_path):
        cands = [_mock_candidate("func_a", 32), _mock_candidate("func_b", 64)]
        stdout, stderr, _rc = _run_scan_captured(tmp_path, json_out=True, candidates=cands)
        assert "func_a" in stderr
        assert "func_b" in stderr
        json.loads(stdout)

    def test_no_candidates_still_valid_json(self, tmp_path):
        stdout, _stderr, _rc = _run_scan_captured(tmp_path, json_out=True, candidates=[])
        parsed = json.loads(stdout)
        assert parsed["summary"]["total_candidates"] == 0


class TestDisplayLabels:
    """Verify display label changes (9.6b, 9.6d)."""

    def test_capacity_label_says_capacity_not_confidence(self, tmp_path):
        stdout, _stderr, _rc = _run_scan_captured(tmp_path)
        assert "[capacity:" in stdout
        assert "confidence]" not in stdout

    def test_signed_gap_shows_bypass(self, tmp_path):
        cand = _mock_candidate()
        cand["signed"] = True
        cand["width_bits"] = 32
        cand["gap"] = 0xFFFFFEFF
        results = _verified_results([cand])
        results["confirmed"][0]["z3"]["gap"] = 0xFFFFFEFF
        results["confirmed"][0]["z3"]["signed_guard"] = True
        stdout, _stderr, _rc = _run_scan_captured(tmp_path, candidates=[cand])
        assert "signed bypass" in stdout


class TestExitCodes:
    """run_scan exits 1 when findings present, 0 when clean."""

    def test_exit_1_when_findings(self, tmp_path):
        _stdout, _stderr, rc = _run_scan_captured(tmp_path)
        assert rc == 1

    def test_exit_0_when_no_findings(self, tmp_path):
        _stdout, _stderr, rc = _run_scan_captured(tmp_path, candidates=[])
        assert rc == 0
