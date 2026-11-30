"""Unit tests for ``binprobe cache`` subcommands (cache_cmd.py)."""

import json
from pathlib import Path

from typer.testing import CliRunner

import binprobe.cli.cache_cmd as cmd
from binprobe.cli.cache_cmd import cache_app

runner = CliRunner()


def _make_entry(cache_dir: Path, name: str, n_pcode: int = 1, manifest=None):
    d = cache_dir / name
    d.mkdir(parents=True, exist_ok=True)
    for i in range(n_pcode):
        (d / f"func_{i}.pcode.json").write_text("{}")
    if manifest is not None:
        (d / "binprobe_meta.json").write_text(json.dumps(manifest))
    return d


class TestCacheList:
    def test_no_cache_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cmd, "CACHE_DIR", tmp_path / "nonexistent")
        result = runner.invoke(cache_app, ["list"])
        assert result.exit_code == 0
        assert "no cache directory" in result.output

    def test_empty_cache(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["list"])
        assert result.exit_code == 0
        assert "cache is empty" in result.output

    def test_one_entry(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        _make_entry(cache_dir, "aaa0" * 16, n_pcode=3)
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["list"])
        assert result.exit_code == 0
        assert "3 functions" in result.output
        assert "1 entries" in result.output

    def test_two_entries_sorted(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        _make_entry(cache_dir, "bbb0" * 16, n_pcode=2)
        _make_entry(cache_dir, "aaa0" * 16, n_pcode=5)
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["list"])
        assert result.exit_code == 0
        lines = result.output.strip().split("\n")
        assert "aaa0" in lines[0]
        assert "bbb0" in lines[1]
        assert "2 entries" in result.output

    def test_dotfile_skipped(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        (cache_dir / ".hidden").mkdir()
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["list"])
        assert "cache is empty" in result.output


class TestCacheClear:
    def test_no_cache_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cmd, "CACHE_DIR", tmp_path / "nonexistent")
        result = runner.invoke(cache_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "no cache directory" in result.output

    def test_empty_cache(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "cache is empty" in result.output

    def test_force_clears(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        _make_entry(cache_dir, "aaa0" * 16)
        _make_entry(cache_dir, "bbb0" * 16)
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "cleared 2 entries" in result.output
        remaining = [d for d in cache_dir.iterdir() if d.is_dir()]
        assert remaining == []

    def test_confirm_prompt_yes(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        _make_entry(cache_dir, "aaa0" * 16)
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["clear"], input="y\n")
        assert result.exit_code == 0
        assert "cleared 1 entries" in result.output

    def test_results_dir_preserved(self, tmp_path, monkeypatch):
        """Bug 8.8g: cache clear must not delete the results/ subdirectory."""
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        _make_entry(cache_dir, "aaa0" * 16)
        results_dir = cache_dir / "results"
        results_dir.mkdir()
        (results_dir / "some_hash").mkdir()
        (results_dir / "some_hash" / "verified.json").write_text("{}")
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "cleared 1 entries" in result.output
        assert results_dir.exists(), "results/ directory was deleted by cache clear"
        assert (results_dir / "some_hash" / "verified.json").exists()

    def test_non_hash_dirs_preserved(self, tmp_path, monkeypatch):
        """Non-hash-named directories (e.g. 'foo') are not deleted."""
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        _make_entry(cache_dir, "aaa0" * 16)
        misc_dir = cache_dir / "foo"
        misc_dir.mkdir()
        (misc_dir / "data.txt").write_text("keep me")
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "cleared 1 entries" in result.output
        assert misc_dir.exists(), "non-hash directory was deleted by cache clear"
        assert (misc_dir / "data.txt").read_text() == "keep me"

    def test_only_hash_dirs_deleted(self, tmp_path, monkeypatch):
        """Only 64-hex-char directories are removed; others survive."""
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        hash1 = "a" * 64
        hash2 = "b" * 64
        _make_entry(cache_dir, hash1)
        _make_entry(cache_dir, hash2)
        (cache_dir / "results").mkdir()
        (cache_dir / "lockfile").mkdir()
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "cleared 2 entries" in result.output
        remaining = {d.name for d in cache_dir.iterdir() if d.is_dir()}
        assert remaining == {"results", "lockfile"}

    def test_empty_cache_with_only_results(self, tmp_path, monkeypatch):
        """Cache with only results/ and no hash dirs reports empty."""
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        (cache_dir / "results").mkdir()
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["clear", "--force"])
        assert result.exit_code == 0
        assert "cache is empty" in result.output


class TestCacheInfo:
    def test_no_cache_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cmd, "CACHE_DIR", tmp_path / "nonexistent")
        result = runner.invoke(cache_app, ["info", "aaa"])
        assert result.exit_code == 1
        assert "no cache directory" in result.output

    def test_no_match(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["info", "zzz"])
        assert result.exit_code == 1
        assert "no cache entry matching" in result.output

    def test_ambiguous_prefix(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        _make_entry(cache_dir, "aaa111")
        _make_entry(cache_dir, "aaa222")
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["info", "aaa"])
        assert result.exit_code == 1
        assert "ambiguous prefix" in result.output

    def test_with_manifest(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        manifest = {
            "hash": "aaa0" * 16,
            "binary": "/path/to/test.ko",
            "n_functions": 42,
            "hash_algo": "sha256",
        }
        _make_entry(cache_dir, "aaa0" * 16, n_pcode=42, manifest=manifest)
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["info", "aaa0"])
        assert result.exit_code == 0
        assert "hash:" in result.output
        assert "/path/to/test.ko" in result.output
        assert "42" in result.output
        assert "size:" in result.output

    def test_missing_manifest(self, tmp_path, monkeypatch):
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        _make_entry(cache_dir, "aaa0" * 16, n_pcode=1)
        monkeypatch.setattr(cmd, "CACHE_DIR", cache_dir)
        result = runner.invoke(cache_app, ["info", "aaa0"])
        assert result.exit_code == 0
        assert "manifest: missing" in result.output
        assert "size:" in result.output
