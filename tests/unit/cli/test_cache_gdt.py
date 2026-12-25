"""Tests for --gdt passthrough and cache invalidation on gdt mismatch."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from binprobe.cache import (
    HASH_ALGO,
    MANIFEST_NAME,
    decompile_to_cache,
    get_cached_decomp,
    hash_file,
)


@pytest.fixture
def fake_binary(tmp_path):
    binary = tmp_path / "test.ko"
    binary.write_bytes(b"fake ELF binary content for testing")
    return binary


@pytest.fixture
def cache_home(tmp_path, monkeypatch):
    cache_dir = tmp_path / ".cache" / "binprobe"
    import binprobe.cache as cache_mod

    monkeypatch.setattr(cache_mod, "CACHE_DIR", cache_dir)
    return cache_dir


def _ghidra_writes(n_pcode=1):
    def run(cmd, *args, **kwargs):
        out = Path(cmd[cmd.index("-o") + 1]) / "functions"
        out.mkdir(parents=True, exist_ok=True)
        for i in range(n_pcode):
            (out / f"f{i}.pcode.json").write_text("{}")
        return MagicMock(returncode=0, stderr="")

    return run


class TestGdtCacheInvalidation:
    def test_cache_miss_gdt_mismatch(self, cache_home, fake_binary, tmp_path):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "f.pcode.json").write_text("{}")
        gdt_a = tmp_path / "a.gdt"
        gdt_a.write_text("")
        manifest = {
            "hash_algo": HASH_ALGO,
            "hash": file_hash,
            "binary": str(fake_binary),
            "binary_name": fake_binary.name,
            "n_functions": 1,
            "gdt": str(gdt_a.resolve()),
        }
        (decomp_dir / MANIFEST_NAME).write_text(json.dumps(manifest))
        result, _h = get_cached_decomp(fake_binary, gdt=None)
        assert result is None

    def test_cache_hit_gdt_match(self, cache_home, fake_binary, tmp_path):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "f.pcode.json").write_text("{}")
        gdt_file = tmp_path / "kernel.gdt"
        gdt_file.write_text("")
        manifest = {
            "hash_algo": HASH_ALGO,
            "hash": file_hash,
            "binary": str(fake_binary),
            "binary_name": fake_binary.name,
            "n_functions": 1,
            "gdt": str(gdt_file.resolve()),
        }
        (decomp_dir / MANIFEST_NAME).write_text(json.dumps(manifest))
        result, _h = get_cached_decomp(fake_binary, gdt=str(gdt_file))
        assert result == decomp_dir

    def test_cache_hit_no_gdt_legacy_manifest(self, cache_home, fake_binary):
        """Legacy manifests without gdt field match when no gdt requested."""
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "f.pcode.json").write_text("{}")
        manifest = {
            "hash_algo": HASH_ALGO,
            "hash": file_hash,
            "binary": str(fake_binary),
            "binary_name": fake_binary.name,
            "n_functions": 1,
        }
        (decomp_dir / MANIFEST_NAME).write_text(json.dumps(manifest))
        result, _h = get_cached_decomp(fake_binary, gdt=None)
        assert result == decomp_dir


class TestGdtPassthrough:
    def test_passes_gdt_flag(self, cache_home, fake_binary, tmp_path):
        file_hash = hash_file(fake_binary)
        gdt_file = tmp_path / "kernel.gdt"
        gdt_file.write_text("")

        with patch("binprobe.cache.subprocess.run") as mock_run:
            mock_run.side_effect = _ghidra_writes(n_pcode=1)
            result_dir, n = decompile_to_cache(fake_binary, file_hash, gdt=str(gdt_file))

            cmd = mock_run.call_args[0][0]
            assert "--gdt" in cmd
            gdt_idx = cmd.index("--gdt")
            assert cmd[gdt_idx + 1] == str(gdt_file.resolve())

            data = json.loads((result_dir / MANIFEST_NAME).read_text())
            assert data["gdt"] == str(gdt_file.resolve())
