"""Integration tests running full pipeline on real decompiled code.

Fixtures are actual Ghidra-decompiled functions from mt_wifi.ko.
"""

import hashlib
import json
import subprocess
import shutil
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FUNCTIONS_DIR = FIXTURES_DIR / "functions"


@pytest.fixture
def results_dir(tmp_path):
    return tmp_path / "results"


@pytest.fixture
def cache_home(tmp_path, monkeypatch):
    cache_dir = tmp_path / ".cache" / "sem-boundcheck"
    import sem_boundcheck.cache as cache_mod
    monkeypatch.setattr(cache_mod, "CACHE_DIR", cache_dir)
    return cache_dir


def has_semgrep():
    return shutil.which("semgrep") is not None


def has_sem_boundcheck():
    return shutil.which("sem-boundcheck") is not None


# ---------------------------------------------------------------------------
# Scanner integration: semgrep on real decompiled C
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not has_semgrep(), reason="semgrep not in PATH")
class TestScannerIntegration:
    def test_scan_finds_allocations_in_frag_function(self, results_dir):
        from sem_boundcheck.scanner import scan
        results_dir.mkdir()
        alloc_json, bounds_json, n_alloc, n_bounds = scan(FUNCTIONS_DIR, results_dir)

        with open(alloc_json) as f:
            alloc_data = json.load(f)
        alloc_results = alloc_data["results"]

        alloc_funcs = {Path(r["path"]).stem.split("_", 2)[-1] for r in alloc_results}
        assert "RTMPDeFragmentDataFrame" in alloc_funcs

    def test_scan_finds_bounds_checks_in_frag_function(self, results_dir):
        from sem_boundcheck.scanner import scan
        results_dir.mkdir()
        alloc_json, bounds_json, n_alloc, n_bounds = scan(FUNCTIONS_DIR, results_dir)

        with open(bounds_json) as f:
            bounds_data = json.load(f)
        bounds_results = bounds_data["results"]

        bound_funcs = {Path(r["path"]).stem.split("_", 2)[-1] for r in bounds_results}
        assert "RTMPDeFragmentDataFrame" in bound_funcs

    def test_scan_finds_alloc_0x800(self, results_dir):
        from sem_boundcheck.scanner import scan
        results_dir.mkdir()
        alloc_json, _, _, _ = scan(FUNCTIONS_DIR, results_dir)

        with open(alloc_json) as f:
            data = json.load(f)

        frag_allocs = [
            r for r in data["results"]
            if "RTMPDeFragmentDataFrame" in r["path"]
        ]
        messages = [r["extra"]["message"] for r in frag_allocs]
        assert any("0x800" in m for m in messages)


# ---------------------------------------------------------------------------
# Full pipeline integration: scanner -> comparator -> verifier
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not has_semgrep(), reason="semgrep not in PATH")
class TestPipelineIntegration:
    def test_full_pipeline_finds_cve(self, results_dir):
        from sem_boundcheck.scanner import scan
        from sem_boundcheck.comparator import compare
        from sem_boundcheck.verifier import verify_all

        results_dir.mkdir()

        alloc_json, bounds_json, _, _ = scan(FUNCTIONS_DIR, results_dir)
        candidates, _, _ = compare(alloc_json, bounds_json)
        results = verify_all(candidates)

        confirmed_funcs = [c["function"] for c in results["confirmed"]]
        assert "RTMPDeFragmentDataFrame" in confirmed_funcs

    def test_cve_has_correct_constants(self, results_dir):
        from sem_boundcheck.scanner import scan
        from sem_boundcheck.comparator import compare
        from sem_boundcheck.verifier import verify_all

        results_dir.mkdir()

        alloc_json, bounds_json, _, _ = scan(FUNCTIONS_DIR, results_dir)
        candidates, _, _ = compare(alloc_json, bounds_json)
        results = verify_all(candidates)

        frag_findings = [
            c for c in results["confirmed"]
            if c["function"] == "RTMPDeFragmentDataFrame"
            and c["alloc_size"] == 0x800
            and c["guard_const"] == 0x92a
        ]
        assert len(frag_findings) >= 1
        finding = frag_findings[0]
        assert finding["gap"] == 298
        assert finding["z3"]["status"] == "sat"
        assert finding["z3"]["gap"] == 298

    def test_pipeline_finds_multiple_functions(self, results_dir):
        from sem_boundcheck.scanner import scan
        from sem_boundcheck.comparator import compare
        from sem_boundcheck.verifier import verify_all

        results_dir.mkdir()

        alloc_json, bounds_json, _, _ = scan(FUNCTIONS_DIR, results_dir)
        candidates, _, _ = compare(alloc_json, bounds_json)
        results = verify_all(candidates)

        confirmed_funcs = set(c["function"] for c in results["confirmed"])
        assert len(confirmed_funcs) >= 2

    def test_no_false_positives_on_clean_function(self, results_dir):
        """RTMPCheckMcast has no allocation, should produce no candidates."""
        from sem_boundcheck.scanner import scan
        from sem_boundcheck.comparator import compare

        clean_dir = results_dir.parent / "clean"
        clean_dir.mkdir()
        results_dir.mkdir()

        # Copy only clean function
        clean_func = FUNCTIONS_DIR / "0001c4cc_d7b40680bc8ddc5182b15335_RTMPCheckMcast.c"
        (clean_dir / clean_func.name).write_text(clean_func.read_text())

        alloc_json, bounds_json, n_alloc, _ = scan(clean_dir, results_dir)
        candidates, _, _ = compare(alloc_json, bounds_json)
        assert len(candidates) == 0


# ---------------------------------------------------------------------------
# CLI integration: run installed binary end-to-end
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not has_sem_boundcheck(), reason="sem-boundcheck not installed")
@pytest.mark.skipif(not has_semgrep(), reason="semgrep not in PATH")
class TestCLIIntegration:
    def test_cli_json_output(self, tmp_path):
        result = subprocess.run(
            [
                "sem-boundcheck",
                str(FUNCTIONS_DIR),
                "-o", str(tmp_path / "results"),
                "--json-output",
            ],
            capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == 0

        # Parse JSON from output (after the human-readable progress lines)
        lines = result.stdout.strip().split("\n")
        json_start = None
        for i, line in enumerate(lines):
            if line.strip().startswith("{"):
                json_start = i
                break
        assert json_start is not None

        data = json.loads("\n".join(lines[json_start:]))
        confirmed_funcs = [c["function"] for c in data["confirmed"]]
        assert "RTMPDeFragmentDataFrame" in confirmed_funcs

    def test_cli_version(self):
        result = subprocess.run(
            ["sem-boundcheck", "--version"],
            capture_output=True, text=True,
        )
        assert result.returncode == 0
        assert "sem-boundcheck" in result.stdout

    def test_cli_produces_results_files(self, tmp_path):
        results_dir = tmp_path / "results"
        subprocess.run(
            [
                "sem-boundcheck",
                str(FUNCTIONS_DIR),
                "-o", str(results_dir),
            ],
            capture_output=True, text=True, timeout=120,
        )
        assert (results_dir / "alloc_findings.json").exists()
        assert (results_dir / "bounds_findings.json").exists()
        assert (results_dir / "candidates.json").exists()
        assert (results_dir / "verified.json").exists()


# ---------------------------------------------------------------------------
# Cache integration: decompilation caching with real fixtures
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not has_semgrep(), reason="semgrep not in PATH")
class TestCacheIntegration:
    def _populate_cache(self, cache_home, binary_path):
        """Populate cache with real fixture functions to simulate ghidra-decomp output."""
        from sem_boundcheck.cache import hash_file, MANIFEST_NAME, HASH_ALGO

        file_hash = hash_file(binary_path)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)

        for fixture in FUNCTIONS_DIR.glob("*.c"):
            (functions_dir / fixture.name).write_text(fixture.read_text())

        manifest = decomp_dir / MANIFEST_NAME
        manifest.write_text(json.dumps({
            "hash_algo": HASH_ALGO,
            "hash": file_hash,
            "binary": str(binary_path),
            "binary_name": binary_path.name,
        }))
        return decomp_dir, file_hash

    def test_cache_hit_skips_decompilation(self, cache_home, tmp_path):
        from sem_boundcheck.cache import ensure_decomp

        binary = tmp_path / "driver.ko"
        binary.write_bytes(b"fake binary for cache test")

        decomp_dir, file_hash = self._populate_cache(cache_home, binary)

        with patch("sem_boundcheck.cache.subprocess.run") as mock_run:
            result_dir, h, cached, n = ensure_decomp(binary)
            mock_run.assert_not_called()
            assert cached is True
            assert result_dir == decomp_dir

    def test_cache_miss_triggers_decompilation(self, cache_home, tmp_path):
        from sem_boundcheck.cache import ensure_decomp, hash_file

        binary = tmp_path / "new_driver.ko"
        binary.write_bytes(b"brand new binary never seen")

        with patch("sem_boundcheck.cache.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stderr="")
            file_hash = hash_file(binary)
            decomp_dir = cache_home / file_hash
            functions_dir = decomp_dir / "functions"
            functions_dir.mkdir(parents=True)
            (functions_dir / "f.c").write_text("int f() {}")

            result_dir, h, cached, n = ensure_decomp(binary)
            mock_run.assert_called_once()
            assert cached is False

    def test_modified_binary_gets_new_cache(self, cache_home, tmp_path):
        from sem_boundcheck.cache import hash_file, get_cache_dir

        binary = tmp_path / "driver.ko"
        binary.write_bytes(b"original content")
        hash_v1 = hash_file(binary)
        self._populate_cache(cache_home, binary)

        binary.write_bytes(b"modified content")
        hash_v2 = hash_file(binary)

        assert hash_v1 != hash_v2
        assert get_cache_dir(hash_v1) != get_cache_dir(hash_v2)

    def test_full_pipeline_with_cached_decomp(self, cache_home, results_dir, tmp_path):
        """Full pipeline using cache-populated fixtures finds CVE."""
        from sem_boundcheck.cache import ensure_decomp
        from sem_boundcheck.scanner import scan
        from sem_boundcheck.comparator import compare
        from sem_boundcheck.verifier import verify_all

        binary = tmp_path / "mt_wifi_fake.ko"
        binary.write_bytes(b"fake mt_wifi binary")
        decomp_dir, _ = self._populate_cache(cache_home, binary)

        result_dir, _, cached, _ = ensure_decomp(binary)
        assert cached is True

        results_dir.mkdir()
        alloc_json, bounds_json, _, _ = scan(result_dir, results_dir)
        candidates, _, _ = compare(alloc_json, bounds_json)
        results = verify_all(candidates)

        confirmed_funcs = [c["function"] for c in results["confirmed"]]
        assert "RTMPDeFragmentDataFrame" in confirmed_funcs

    def test_cache_stores_manifest(self, cache_home, tmp_path):
        from sem_boundcheck.cache import hash_file, MANIFEST_NAME

        binary = tmp_path / "driver.ko"
        binary.write_bytes(b"test binary content")
        decomp_dir, file_hash = self._populate_cache(cache_home, binary)

        manifest_path = decomp_dir / MANIFEST_NAME
        assert manifest_path.exists()

        data = json.loads(manifest_path.read_text())
        assert data["hash"] == file_hash
        assert data["binary_name"] == "driver.ko"
