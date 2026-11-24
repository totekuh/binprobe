"""Unit tests for ``binprobe results`` subcommands (results_cmd.py)."""

import json

from typer.testing import CliRunner

import binprobe.cli.results_cmd as cmd
from binprobe.cli.results_cmd import (
    _filter_confidence,
    _find_entry,
    results_app,
)

runner = CliRunner()

HASH_A = "aaa0" * 16
HASH_B = "bbb0" * 16


def _manifest(hash_hex=HASH_A, binary="test.ko", n_cand=3, n_conf=1):
    return {
        "hash": hash_hex,
        "binary_name": binary,
        "binary": f"/path/to/{binary}",
        "timestamp": "2026-11-24T12:00:00",
        "n_candidates": n_cand,
        "n_confirmed": n_conf,
    }


def _verified(confirmed=None):
    if confirmed is None:
        confirmed = [
            {
                "function": "vuln_func",
                "file": "/tmp/vuln_func.pcode.json",
                "sink": "memcpy",
                "alloc_hex": "0x40",
                "alloc_size": 64,
                "alloc_call": "malloc(64)",
                "capacity_confidence": "high",
                "guard_check": "INT_LESSEQUAL",
                "guard_type": "wrong_bound",
                "guard_hex": "0x80",
                "guard_const": 128,
                "z3": {
                    "gap": 64,
                    "data_size": 128,
                    "overflow_bytes": 64,
                    "signed_guard": False,
                },
            }
        ]
    return {
        "confirmed": confirmed,
        "unconfirmed": [],
        "summary": {
            "total_candidates": 3,
            "confirmed_overflows": len(confirmed),
            "unconfirmed": 0,
        },
    }


class TestResultsList:
    def test_empty(self, monkeypatch):
        monkeypatch.setattr(cmd, "list_results", lambda: [])
        result = runner.invoke(results_app, ["list"])
        assert result.exit_code == 0
        assert "no cached results" in result.output

    def test_one_entry(self, tmp_path, monkeypatch):
        d = tmp_path / HASH_A
        d.mkdir()
        monkeypatch.setattr(cmd, "list_results", lambda: [(d, _manifest())])
        result = runner.invoke(results_app, ["list"])
        assert result.exit_code == 0
        assert "test.ko" in result.output
        assert "1 results" in result.output

    def test_multiple_entries(self, tmp_path, monkeypatch):
        d1 = tmp_path / HASH_A
        d2 = tmp_path / HASH_B
        d1.mkdir()
        d2.mkdir()
        monkeypatch.setattr(
            cmd,
            "list_results",
            lambda: [(d1, _manifest(HASH_A)), (d2, _manifest(HASH_B, binary="other.ko"))],
        )
        result = runner.invoke(results_app, ["list"])
        assert result.exit_code == 0
        assert "2 results" in result.output

    def test_no_manifest(self, tmp_path, monkeypatch):
        d = tmp_path / HASH_A
        d.mkdir()
        monkeypatch.setattr(cmd, "list_results", lambda: [(d, None)])
        result = runner.invoke(results_app, ["list"])
        assert "(no manifest)" in result.output


class TestResultsShow:
    def _patch_entry(self, monkeypatch, tmp_path, verified=None, manifest=None):
        entry = tmp_path / HASH_A
        entry.mkdir(exist_ok=True)
        (entry / "verified.json").write_text(json.dumps(verified or _verified()))
        monkeypatch.setattr(cmd, "_find_entry", lambda _: entry)
        monkeypatch.setattr(cmd, "read_verified", lambda _: verified or _verified())
        monkeypatch.setattr(cmd, "read_manifest", lambda _: manifest or _manifest())
        return entry

    def test_no_match(self, monkeypatch):
        monkeypatch.setattr(cmd, "_find_entry", lambda _: None)
        result = runner.invoke(results_app, ["show", "zzz"])
        assert result.exit_code == 1

    def test_json_format(self, tmp_path, monkeypatch):
        self._patch_entry(monkeypatch, tmp_path)
        result = runner.invoke(results_app, ["show", "aaa", "--format", "json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert "confirmed" in data

    def test_sarif_format(self, tmp_path, monkeypatch):
        self._patch_entry(monkeypatch, tmp_path)
        monkeypatch.setattr(cmd, "to_sarif", lambda v, artifact_uri=None: {"runs": []})
        result = runner.invoke(results_app, ["show", "aaa", "--format", "sarif"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert "runs" in data

    def test_default_format(self, tmp_path, monkeypatch):
        self._patch_entry(monkeypatch, tmp_path)
        result = runner.invoke(results_app, ["show", "aaa"])
        assert result.exit_code == 0
        assert "vuln_func" in result.output
        assert "sat" in result.output

    def test_confidence_filter(self, tmp_path, monkeypatch):
        low_finding = {
            "function": "low_func",
            "file": "/tmp/low.pcode.json",
            "sink": "memcpy",
            "alloc_hex": "0x10",
            "alloc_size": 16,
            "alloc_call": "malloc(16)",
            "capacity_confidence": "low",
            "guard_check": "INT_LESSEQUAL",
            "guard_type": "wrong_bound",
            "guard_hex": "0x20",
            "guard_const": 32,
            "z3": {"gap": 16, "data_size": 32, "overflow_bytes": 16, "signed_guard": False},
        }
        v = _verified(confirmed=[low_finding])
        self._patch_entry(monkeypatch, tmp_path, verified=v)
        result = runner.invoke(results_app, ["show", "aaa", "--confidence", "high"])
        assert result.exit_code == 0
        assert "showing 0" in result.output
        assert "of 1 confirmed" in result.output

    def test_output_dir(self, tmp_path, monkeypatch):
        entry = self._patch_entry(monkeypatch, tmp_path)
        (entry / "candidates.json").write_text("[]")
        out_dir = tmp_path / "export"
        result = runner.invoke(results_app, ["show", "aaa", "-o", str(out_dir)])
        assert result.exit_code == 0
        assert "exported" in result.output
        assert out_dir.exists()

    def test_no_verified_json(self, tmp_path, monkeypatch):
        entry = tmp_path / HASH_A
        entry.mkdir(exist_ok=True)
        monkeypatch.setattr(cmd, "_find_entry", lambda _: entry)
        monkeypatch.setattr(cmd, "read_verified", lambda _: None)
        result = runner.invoke(results_app, ["show", "aaa", "--format", "json"])
        assert result.exit_code == 1
        assert "no verified.json" in result.output


class TestResultsClear:
    def test_no_results_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cmd, "RESULTS_DIR", tmp_path / "nonexistent")
        result = runner.invoke(results_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "no results directory" in result.output

    def test_empty(self, tmp_path, monkeypatch):
        rdir = tmp_path / "results"
        rdir.mkdir()
        monkeypatch.setattr(cmd, "RESULTS_DIR", rdir)
        result = runner.invoke(results_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "no cached results" in result.output

    def test_force_clears(self, tmp_path, monkeypatch):
        rdir = tmp_path / "results"
        rdir.mkdir()
        (rdir / HASH_A).mkdir()
        (rdir / HASH_B).mkdir()
        monkeypatch.setattr(cmd, "RESULTS_DIR", rdir)
        result = runner.invoke(results_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "cleared 2 results" in result.output
        remaining = [d for d in rdir.iterdir() if d.is_dir()]
        assert remaining == []


class TestFilterConfidence:
    def test_filters_by_level(self):
        v = _verified(
            confirmed=[
                {"capacity_confidence": "high", "function": "h"},
                {"capacity_confidence": "low", "function": "l"},
            ]
        )
        result = _filter_confidence(v, "high")
        assert len(result["confirmed"]) == 1
        assert result["confirmed"][0]["function"] == "h"
        assert result["summary"]["confirmed_overflows"] == 1

    def test_empty_stays_empty(self):
        v = _verified(confirmed=[])
        result = _filter_confidence(v, "high")
        assert result["confirmed"] == []


class TestFindEntry:
    def test_no_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cmd, "RESULTS_DIR", tmp_path / "nonexistent")
        assert _find_entry("aaa") is None

    def test_no_match(self, tmp_path, monkeypatch):
        rdir = tmp_path / "results"
        rdir.mkdir()
        monkeypatch.setattr(cmd, "RESULTS_DIR", rdir)
        assert _find_entry("zzz") is None

    def test_unique_match(self, tmp_path, monkeypatch):
        rdir = tmp_path / "results"
        rdir.mkdir()
        entry = rdir / HASH_A
        entry.mkdir()
        monkeypatch.setattr(cmd, "RESULTS_DIR", rdir)
        assert _find_entry("aaa0") == entry

    def test_ambiguous(self, tmp_path, monkeypatch):
        rdir = tmp_path / "results"
        rdir.mkdir()
        (rdir / "aaa111").mkdir()
        (rdir / "aaa222").mkdir()
        monkeypatch.setattr(cmd, "RESULTS_DIR", rdir)
        assert _find_entry("aaa") is None
