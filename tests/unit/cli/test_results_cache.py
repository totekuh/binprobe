"""Unit tests for the results cache (scan results keyed by binary SHA-256).

Each test uses a monkeypatched RESULTS_DIR pointing at tmp_path so nothing
touches the real ~/.cache/binprobe/results/.
"""

import json
from pathlib import Path

import pytest

import binprobe.results_cache as rc
from binprobe.results_cache import (
    list_results,
    read_manifest,
    read_verified,
    write_results,
)

HASH_A = "aaa0" * 16
HASH_B = "bbb0" * 16


@pytest.fixture
def results_home(tmp_path, monkeypatch):
    rdir = tmp_path / "results"
    monkeypatch.setattr(rc, "RESULTS_DIR", rdir)
    return rdir


def _candidates():
    return [
        {"function": "vuln", "alloc_size": 64, "guard_const": 128, "gap": 64},
        {"function": "vuln2", "alloc_size": 32, "guard_const": 64, "gap": 32},
    ]


def _verified(candidates=None):
    n = len(candidates) if candidates else 2
    return {
        "confirmed": [{"function": "vuln", "z3": {"status": "sat"}}],
        "unconfirmed": [],
        "summary": {
            "total_candidates": n,
            "confirmed_overflows": 1,
            "unconfirmed": 0,
        },
    }


class TestWriteResults:
    def test_writes_all_files_with_sarif(self, results_home):
        sarif = {"version": "2.1.0", "runs": []}
        d = write_results(HASH_A, Path("/bin/test.ko"), _candidates(), _verified(), sarif=sarif)
        assert (d / "candidates.json").exists()
        assert (d / "verified.json").exists()
        assert (d / "results.sarif").exists()
        assert (d / "results_meta.json").exists()

    def test_no_sarif_skips_file(self, results_home):
        d = write_results(HASH_A, Path("/bin/test.ko"), _candidates(), _verified())
        assert not (d / "results.sarif").exists()
        assert (d / "candidates.json").exists()

    def test_manifest_fields(self, results_home):
        cands = _candidates()
        d = write_results(HASH_A, Path("/bin/test.ko"), cands, _verified(cands))
        manifest = json.loads((d / "results_meta.json").read_text())
        assert manifest["hash"] == HASH_A
        assert manifest["binary_name"] == "test.ko"
        assert manifest["n_candidates"] == 2
        assert manifest["n_confirmed"] == 1
        assert "timestamp" in manifest

    def test_binary_path_none(self, results_home):
        d = write_results(HASH_A, None, _candidates(), _verified())
        manifest = json.loads((d / "results_meta.json").read_text())
        assert manifest["binary"] is None
        assert manifest["binary_name"] is None

    def test_roundtrip_candidates(self, results_home):
        cands = _candidates()
        d = write_results(HASH_A, Path("/bin/test.ko"), cands, _verified(cands))
        loaded = json.loads((d / "candidates.json").read_text())
        assert loaded == cands

    def test_returns_results_dir(self, results_home):
        d = write_results(HASH_A, Path("/bin/test.ko"), _candidates(), _verified())
        assert d == results_home / HASH_A


class TestReadManifest:
    def test_valid_manifest(self, results_home):
        d = write_results(HASH_A, Path("/bin/test.ko"), _candidates(), _verified())
        manifest = read_manifest(d)
        assert manifest is not None
        assert manifest["hash"] == HASH_A

    def test_missing_manifest(self, results_home):
        d = results_home / HASH_A
        d.mkdir(parents=True)
        assert read_manifest(d) is None

    def test_corrupt_manifest(self, results_home):
        d = results_home / HASH_A
        d.mkdir(parents=True)
        (d / "results_meta.json").write_text("{corrupt")
        assert read_manifest(d) is None


class TestReadVerified:
    def test_valid_verified(self, results_home):
        d = write_results(HASH_A, Path("/bin/test.ko"), _candidates(), _verified())
        verified = read_verified(d)
        assert verified is not None
        assert "confirmed" in verified

    def test_missing_verified(self, results_home):
        d = results_home / HASH_A
        d.mkdir(parents=True)
        assert read_verified(d) is None

    def test_corrupt_verified(self, results_home):
        d = results_home / HASH_A
        d.mkdir(parents=True)
        (d / "verified.json").write_text("not json")
        assert read_verified(d) is None


class TestListResults:
    def test_no_results_dir(self, results_home):
        assert list_results() == []

    def test_sorted_newest_first(self, results_home):
        for h, ts in [(HASH_A, "2026-01-01T00:00:00"), (HASH_B, "2026-06-01T00:00:00")]:
            d = results_home / h
            d.mkdir(parents=True)
            (d / "results_meta.json").write_text(json.dumps({"hash": h, "timestamp": ts}))
        entries = list_results()
        assert len(entries) == 2
        assert entries[0][1]["hash"] == HASH_B
        assert entries[1][1]["hash"] == HASH_A

    def test_skips_dotfiles_and_files(self, results_home):
        results_home.mkdir(parents=True)
        (results_home / ".lock").mkdir()
        (results_home / "not_a_dir.txt").write_text("x")
        d = results_home / HASH_A
        d.mkdir()
        (d / "results_meta.json").write_text(json.dumps({"hash": HASH_A, "timestamp": ""}))
        entries = list_results()
        assert len(entries) == 1
        assert entries[0][1]["hash"] == HASH_A

    def test_missing_manifest_included(self, results_home):
        results_home.mkdir(parents=True)
        (results_home / HASH_A).mkdir()
        entries = list_results()
        assert len(entries) == 1
        assert entries[0][1] is None


class TestStrPath:
    def test_write_results_str_path(self, results_home):
        d = write_results(HASH_A, "/tmp/test.ko", _candidates(), _verified())
        manifest = read_manifest(d)
        assert manifest["binary_name"] == "test.ko"


class TestBinaryGarbage:
    def test_read_manifest_binary_garbage(self, results_home):
        d = results_home / HASH_A
        d.mkdir(parents=True)
        (d / "results_meta.json").write_bytes(b"\x80\xff\xfe")
        assert read_manifest(d) is None
