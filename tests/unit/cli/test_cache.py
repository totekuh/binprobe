"""Unit and integration tests for the decompilation cache."""

import hashlib
import json
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from binprobe.cache import (
    HASH_ALGO,
    MANIFEST_NAME,
    decompile_to_cache,
    ensure_decomp,
    get_cache_dir,
    get_cached_decomp,
    hash_file,
)


@pytest.fixture
def fake_binary(tmp_path):
    binary = tmp_path / "test.ko"
    binary.write_bytes(b"fake ELF binary content for testing")
    return binary


@pytest.fixture
def fake_binary_alt(tmp_path):
    binary = tmp_path / "test_modified.ko"
    binary.write_bytes(b"different binary content entirely")
    return binary


@pytest.fixture
def cache_home(tmp_path, monkeypatch):
    cache_dir = tmp_path / ".cache" / "binprobe"
    import binprobe.cache as cache_mod

    monkeypatch.setattr(cache_mod, "CACHE_DIR", cache_dir)
    return cache_dir


def _ghidra_writes(n_pcode=1, only_c=False):
    """A subprocess.run side_effect that simulates ghidra writing to its -o dir."""

    def run(cmd, *args, **kwargs):
        out = Path(cmd[cmd.index("-o") + 1]) / "functions"
        out.mkdir(parents=True, exist_ok=True)
        if only_c:
            (out / "f.c").write_text("int f(){}")
        else:
            for i in range(n_pcode):
                (out / f"f{i}.pcode.json").write_text("{}")
        return MagicMock(returncode=0, stderr="")

    return run


class TestHashFile:
    def test_deterministic(self, fake_binary):
        h1 = hash_file(fake_binary)
        h2 = hash_file(fake_binary)
        assert h1 == h2

    def test_matches_hashlib(self, fake_binary):
        expected = hashlib.sha256(fake_binary.read_bytes()).hexdigest()
        assert hash_file(fake_binary) == expected

    def test_different_content_different_hash(self, fake_binary, fake_binary_alt):
        assert hash_file(fake_binary) != hash_file(fake_binary_alt)

    def test_hex_string_format(self, fake_binary):
        h = hash_file(fake_binary)
        assert len(h) == 64
        assert all(c in "0123456789abcdef" for c in h)

    def test_larger_binary(self, tmp_path):
        # Hash a larger synthetic file to exercise the chunked read path.
        binary = tmp_path / "large.ko"
        binary.write_bytes(b"\x7fELF" + b"\x00" * (1 << 20))
        h = hash_file(binary)
        assert len(h) == 64
        assert h == hashlib.sha256(binary.read_bytes()).hexdigest()


class TestGetCacheDir:
    def test_returns_path_under_cache(self, cache_home):
        h = "abc123"
        result = get_cache_dir(h)
        assert result == cache_home / "abc123"


class TestGetCachedDecomp:
    def test_cache_miss_no_dir(self, cache_home, fake_binary):
        result, file_hash = get_cached_decomp(fake_binary)
        assert result is None
        assert len(file_hash) == 64

    def test_cache_miss_empty_functions(self, cache_home, fake_binary):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        (decomp_dir / "functions").mkdir(parents=True)
        # Empty functions dir = cache miss
        result, _h = get_cached_decomp(fake_binary)
        assert result is None

    def test_cache_hit(self, cache_home, fake_binary):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "some_func.c").write_text("int foo() { return 0; }")
        (functions_dir / "some_func.pcode.json").write_text("{}")

        manifest = decomp_dir / MANIFEST_NAME
        manifest.write_text(
            json.dumps(
                {
                    "hash_algo": HASH_ALGO,
                    "hash": file_hash,
                    "binary": str(fake_binary),
                    "binary_name": fake_binary.name,
                    "n_functions": 1,
                }
            )
        )

        result, h = get_cached_decomp(fake_binary)
        assert result == decomp_dir
        assert h == file_hash

    def test_cache_miss_hash_mismatch(self, cache_home, fake_binary):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "some_func.c").write_text("int foo() { return 0; }")

        # Write manifest with wrong hash
        manifest = decomp_dir / MANIFEST_NAME
        manifest.write_text(
            json.dumps(
                {
                    "hash_algo": HASH_ALGO,
                    "hash": "wrong_hash_value",
                    "binary": str(fake_binary),
                }
            )
        )

        result, _h = get_cached_decomp(fake_binary)
        assert result is None

    def test_cache_miss_no_manifest(self, cache_home, fake_binary):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "some_func.c").write_text("int foo() { return 0; }")
        (functions_dir / "some_func.pcode.json").write_text("{}")
        # No manifest file = cache miss
        result, _h = get_cached_decomp(fake_binary)
        assert result is None


class TestDecompileToCache:
    def test_calls_ghidra_decomp(self, cache_home, fake_binary):
        file_hash = hash_file(fake_binary)

        with patch("binprobe.cache.subprocess.run") as mock_run:
            mock_run.side_effect = _ghidra_writes(n_pcode=2)

            result_dir, n = decompile_to_cache(fake_binary, file_hash)

            mock_run.assert_called_once()
            cmd = mock_run.call_args[0][0]
            assert cmd[0] == "ghidra-decomp"
            assert "--combined" in cmd
            assert "--pcode" in cmd
            assert "--alloc-map" in cmd
            assert "--struct-map" in cmd
            assert str(fake_binary) in cmd

            assert result_dir == cache_home / file_hash
            assert n == 2

            manifest = result_dir / MANIFEST_NAME
            assert manifest.exists()
            data = json.loads(manifest.read_text())
            assert data["hash"] == file_hash
            assert data["n_functions"] == 2
            assert data["gdt"] is None

    def test_raises_on_failure(self, cache_home, fake_binary):
        with patch("binprobe.cache.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stderr="Ghidra error")
            with pytest.raises(RuntimeError, match="ghidra-decomp failed"):
                decompile_to_cache(fake_binary)

    def test_stale_cache_replaced_wholesale(self, cache_home, fake_binary):
        # A prior decomp (possibly from a different tool version) must be replaced
        # entirely, not merged — no orphaned files linger.
        file_hash = hash_file(fake_binary)
        final = cache_home / file_hash / "functions"
        final.mkdir(parents=True)
        (final / "OLD.pcode.json").write_text("{}")
        (final / "stale.c").write_text("x")
        with patch("binprobe.cache.subprocess.run") as mock_run:
            mock_run.side_effect = _ghidra_writes(n_pcode=1)
            decompile_to_cache(fake_binary, file_hash)
        names = {p.name for p in (cache_home / file_hash / "functions").glob("*")}
        assert "OLD.pcode.json" not in names
        assert "stale.c" not in names
        assert "f0.pcode.json" in names

    def test_raises_when_exit0_but_no_pcode(self, cache_home, fake_binary):
        # Exit 0 with no *.pcode.json must not be cached as a clean (empty) scan.
        with patch("binprobe.cache.subprocess.run") as mock_run:
            mock_run.side_effect = _ghidra_writes(only_c=True)  # a .c but no pcode
            with pytest.raises(RuntimeError, match="no .*pcode.json"):
                decompile_to_cache(fake_binary)


class TestCacheCompleteness:
    """A cache is reused only when its function count matches the manifest."""

    def _populate(self, cache_home, fake_binary, n_files, manifest_count):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        for i in range(n_files):
            (functions_dir / f"f{i}.pcode.json").write_text("{}")
        manifest = {
            "hash_algo": HASH_ALGO,
            "hash": file_hash,
            "binary": str(fake_binary),
            "binary_name": fake_binary.name,
        }
        if manifest_count is not None:
            manifest["n_functions"] = manifest_count
        (decomp_dir / MANIFEST_NAME).write_text(json.dumps(manifest))
        return decomp_dir

    def test_hit_on_matching_count(self, cache_home, fake_binary):
        decomp_dir = self._populate(cache_home, fake_binary, n_files=2, manifest_count=2)
        result, _h = get_cached_decomp(fake_binary)
        assert result == decomp_dir

    def test_miss_on_count_mismatch(self, cache_home, fake_binary):
        # Manifest claims 5 but only 3 on disk: a partial/truncated decomp.
        self._populate(cache_home, fake_binary, n_files=3, manifest_count=5)
        result, _h = get_cached_decomp(fake_binary)
        assert result is None

    def test_miss_on_legacy_manifest_without_count(self, cache_home, fake_binary):
        self._populate(cache_home, fake_binary, n_files=2, manifest_count=None)
        result, _h = get_cached_decomp(fake_binary)
        assert result is None


class TestEnsureDecomp:
    def test_returns_cached_when_available(self, cache_home, fake_binary):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "f.c").write_text("int f() {}")
        (functions_dir / "f.pcode.json").write_text("{}")

        manifest = decomp_dir / MANIFEST_NAME
        manifest.write_text(
            json.dumps(
                {
                    "hash_algo": HASH_ALGO,
                    "hash": file_hash,
                    "binary": str(fake_binary),
                    "binary_name": fake_binary.name,
                    "n_functions": 1,
                }
            )
        )

        result_dir, _h, cached, n = ensure_decomp(fake_binary)
        assert cached is True
        assert result_dir == decomp_dir
        assert n == 1

    def test_decompiles_on_cache_miss(self, cache_home, fake_binary):
        with patch("binprobe.cache.subprocess.run") as mock_run:
            mock_run.side_effect = _ghidra_writes(n_pcode=1)

            _result_dir, _h, cached, n = ensure_decomp(fake_binary)
            assert cached is False
            assert n == 1
            mock_run.assert_called_once()

    def test_different_binary_different_cache(self, cache_home, fake_binary, fake_binary_alt):
        h1 = hash_file(fake_binary)
        h2 = hash_file(fake_binary_alt)
        assert h1 != h2
        assert get_cache_dir(h1) != get_cache_dir(h2)


class TestCachePopulateAndRetrieve:
    """A populated cache dir (functions + manifest) is retrieved on hash match."""

    def test_populate_and_retrieve(self, cache_home, fake_binary):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)

        name = "00001000_deadbeef_example.pcode.json"
        (functions_dir / name).write_text('{"schema_version": 7, "function": "x"}')
        (functions_dir / "00001000_deadbeef_example.c").write_text("void x(){}")

        manifest = decomp_dir / MANIFEST_NAME
        manifest.write_text(
            json.dumps(
                {
                    "hash_algo": HASH_ALGO,
                    "hash": file_hash,
                    "binary": str(fake_binary),
                    "binary_name": fake_binary.name,
                    "n_functions": 1,
                }
            )
        )

        result, _h = get_cached_decomp(fake_binary)
        assert result is not None
        assert (result / "functions" / name).exists()


class TestCorruptManifest:
    def test_corrupt_json_treated_as_cache_miss(self, cache_home, fake_binary):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "func.pcode.json").write_text("{}")

        manifest = decomp_dir / MANIFEST_NAME
        manifest.write_text("{not valid json at all")

        result, _h = get_cached_decomp(fake_binary)
        assert result is None

    def test_corrupt_manifest_logs_warning(self, cache_home, fake_binary, caplog):
        file_hash = hash_file(fake_binary)
        decomp_dir = cache_home / file_hash
        functions_dir = decomp_dir / "functions"
        functions_dir.mkdir(parents=True)
        (functions_dir / "func.pcode.json").write_text("{}")

        manifest = decomp_dir / MANIFEST_NAME
        manifest.write_text("{not valid json at all")

        with caplog.at_level(logging.WARNING, logger="binprobe.cache"):
            get_cached_decomp(fake_binary)
        warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert len(warnings) >= 1
        assert "corrupt" in warnings[0].message.lower()
