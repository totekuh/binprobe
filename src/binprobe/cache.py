"""Decompilation cache keyed by binary SHA-256.

Stores decompiled output in ~/.cache/binprobe/<sha256>/.
Reuses cached output when hash matches, re-decompiles when it differs.
"""

import fcntl
import hashlib
import json
import logging
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

log = logging.getLogger(__name__)

CACHE_DIR = Path.home() / ".cache" / "binprobe"
MANIFEST_NAME = "binprobe_meta.json"
HASH_ALGO = "sha256"
BUF_SIZE = 1 << 20  # 1 MiB read chunks


def hash_file(path):
    h = hashlib.new(HASH_ALGO)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(BUF_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _read_manifest(decomp_dir):
    manifest = decomp_dir / MANIFEST_NAME
    if not manifest.exists():
        return None
    try:
        with open(manifest) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        # A corrupt/truncated manifest is treated as no manifest -> re-decompile,
        # rather than crashing on a half-written cache.
        log.warning("corrupt or unreadable cache manifest %s, will re-decompile", manifest)
        return None


def _write_manifest(decomp_dir, binary_path, file_hash, n_functions, gdt=None):
    manifest = decomp_dir / MANIFEST_NAME
    data = {
        "hash_algo": HASH_ALGO,
        "hash": file_hash,
        "binary": str(binary_path),
        "binary_name": binary_path.name,
        # Recorded so a partial/truncated decomp (ghidra exited 0 but wrote fewer
        # functions) is detected on reuse instead of silently analysing a subset.
        "n_functions": n_functions,
        "gdt": str(Path(gdt).resolve()) if gdt else None,
    }
    with open(manifest, "w") as f:
        json.dump(data, f, indent=2)


def get_cache_dir(file_hash):
    return CACHE_DIR / file_hash


def get_cached_decomp(binary_path, gdt=None):
    """Return cached decompilation dir if hash matches, else None."""
    file_hash = hash_file(binary_path)
    decomp_dir = get_cache_dir(file_hash)

    if not decomp_dir.exists():
        return None, file_hash

    functions_dir = decomp_dir / "functions"
    if not functions_dir.is_dir():
        return None, file_hash

    # The pcode engine needs the *.pcode.json sidecars, not just the .c files.
    n_files = len(list(functions_dir.glob("*.pcode.json")))
    if n_files == 0:
        return None, file_hash

    manifest = _read_manifest(decomp_dir)
    if not manifest or manifest.get("hash") != file_hash:
        return None, file_hash

    # The cache is valid only if the function count matches what the manifest
    # recorded. A missing count (legacy manifest) or a mismatch (partial decomp,
    # disk filled mid-write) means the cache is incomplete -> re-decompile.
    expected = manifest.get("n_functions")
    if expected != n_files:
        return None, file_hash

    # A decomp produced with a different --gdt (or none) is a cache miss.
    cached_gdt = manifest.get("gdt")
    expected_gdt = str(Path(gdt).resolve()) if gdt else None
    if cached_gdt != expected_gdt:
        return None, file_hash

    return decomp_dir, file_hash


@contextmanager
def _hash_lock(file_hash):
    """Serialize decompilation for one binary hash across concurrent runs."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(CACHE_DIR / f".{file_hash}.lock"), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def decompile_to_cache(binary_path, file_hash=None, ghidra_decomp="ghidra-decomp", gdt=None):
    """Decompile binary and store in cache. Return ``(cache_dir, n_functions)``.

    Decompiles into a private temporary directory, then atomically swaps it into
    place — so a concurrent reader never sees a half-written cache, and a stale
    cache (orphaned files from a previous tool version) is replaced wholesale
    rather than merged. A per-hash lock serializes concurrent decompilations.
    """
    if file_hash is None:
        file_hash = hash_file(binary_path)

    final_dir = get_cache_dir(file_hash)

    with _hash_lock(file_hash):
        tmp_dir = Path(tempfile.mkdtemp(prefix=f".{file_hash}.tmp-", dir=CACHE_DIR))
        try:
            cmd = [
                ghidra_decomp,
                "--combined",
                "--pcode",
                "--alloc-map",
                "--struct-map",
                "-o",
                str(tmp_dir),
                str(binary_path),
            ]
            if gdt:
                cmd.insert(-1, "--gdt")
                cmd.insert(-1, str(Path(gdt).resolve()))
            result = subprocess.run(cmd, check=False, capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError(
                    f"ghidra-decomp failed (exit {result.returncode}):\n{result.stderr}"
                )

            n_files = len(list((tmp_dir / "functions").glob("*.pcode.json")))
            if n_files == 0:
                raise RuntimeError(
                    f"ghidra-decomp exited 0 but produced no *.pcode.json in "
                    f"{tmp_dir / 'functions'}"
                )

            _write_manifest(tmp_dir, binary_path, file_hash, n_files, gdt=gdt)

            if final_dir.exists():
                shutil.rmtree(final_dir)
            os.replace(tmp_dir, final_dir)
            tmp_dir = None  # swapped in; nothing to clean up
        finally:
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    return final_dir, n_files


def ensure_decomp(binary_path, ghidra_decomp="ghidra-decomp", gdt=None):
    """Return decompilation dir, decompiling if needed. Returns (dir, hash, cached)."""
    cached_dir, file_hash = get_cached_decomp(binary_path, gdt=gdt)
    if cached_dir is not None:
        n = len(list((cached_dir / "functions").glob("*.pcode.json")))
        return cached_dir, file_hash, True, n

    decomp_dir, n = decompile_to_cache(binary_path, file_hash, ghidra_decomp, gdt=gdt)
    return decomp_dir, file_hash, False, n
