"""Decompilation cache keyed by binary SHA-256.

Stores decompiled output in ~/.cache/sem-boundcheck/<sha256>/.
Reuses cached output when hash matches, re-decompiles when it differs.
"""

import hashlib
import json
import subprocess
from pathlib import Path

CACHE_DIR = Path.home() / ".cache" / "sem-boundcheck"
MANIFEST_NAME = "sem_boundcheck_meta.json"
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
    with open(manifest) as f:
        return json.load(f)


def _write_manifest(decomp_dir, binary_path, file_hash):
    manifest = decomp_dir / MANIFEST_NAME
    data = {
        "hash_algo": HASH_ALGO,
        "hash": file_hash,
        "binary": str(binary_path),
        "binary_name": binary_path.name,
    }
    with open(manifest, "w") as f:
        json.dump(data, f, indent=2)


def get_cache_dir(file_hash):
    return CACHE_DIR / file_hash


def get_cached_decomp(binary_path):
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
    if manifest and manifest.get("hash") == file_hash:
        return decomp_dir, file_hash

    return None, file_hash


def decompile_to_cache(binary_path, file_hash=None, ghidra_decomp="ghidra-decomp"):
    """Decompile binary and store in cache. Return cache dir path."""
    if file_hash is None:
        file_hash = hash_file(binary_path)

    decomp_dir = get_cache_dir(file_hash)
    decomp_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        ghidra_decomp,
        "--combined",
        "--pcode",
        "-o",
        str(decomp_dir),
        str(binary_path),
    ]
    result = subprocess.run(cmd, check=False, capture_output=True, text=True)

    if result.returncode != 0:
        raise RuntimeError(
            f"ghidra-decomp failed (exit {result.returncode}):\n{result.stderr}"
        )

    _write_manifest(decomp_dir, binary_path, file_hash)

    n_files = len(list((decomp_dir / "functions").glob("*.pcode.json")))
    return decomp_dir, n_files


def ensure_decomp(binary_path, ghidra_decomp="ghidra-decomp"):
    """Return decompilation dir, decompiling if needed. Returns (dir, hash, cached)."""
    cached_dir, file_hash = get_cached_decomp(binary_path)
    if cached_dir is not None:
        n = len(list((cached_dir / "functions").glob("*.pcode.json")))
        return cached_dir, file_hash, True, n

    decomp_dir, n = decompile_to_cache(binary_path, file_hash, ghidra_decomp)
    return decomp_dir, file_hash, False, n
