"""Results cache keyed by binary SHA-256.

Stores scan results in ~/.cache/binprobe/results/<sha256>/.
Mirrors the decompilation cache pattern from cache.py.
"""

import json
import logging
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

log = logging.getLogger(__name__)

RESULTS_DIR = Path.home() / ".cache" / "binprobe" / "results"
MANIFEST_NAME = "results_meta.json"


def get_results_dir(file_hash):
    return RESULTS_DIR / file_hash


def write_results(file_hash, binary_path, candidates, verified, sarif=None):
    """Write scan results to the cache. Returns the results directory.

    Writes into a temporary directory first, then atomically swaps it into
    place so a concurrent reader never sees a half-written result set.
    """
    if binary_path is not None:
        binary_path = Path(binary_path)
    final_dir = get_results_dir(file_hash)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    tmp_dir = Path(tempfile.mkdtemp(prefix=f".{file_hash}.tmp-", dir=RESULTS_DIR))
    try:
        with open(tmp_dir / "candidates.json", "w") as f:
            json.dump(candidates, f, indent=2)

        with open(tmp_dir / "verified.json", "w") as f:
            json.dump(verified, f, indent=2)

        if sarif is not None:
            with open(tmp_dir / "results.sarif", "w") as f:
                json.dump(sarif, f, indent=2)

        summary = verified.get("summary", {})
        manifest = {
            "hash": file_hash,
            "binary": str(binary_path) if binary_path else None,
            "binary_name": binary_path.name if binary_path else None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "binprobe_version": __version__,
            "n_candidates": summary.get("total_candidates", len(candidates)),
            "n_confirmed": summary.get("confirmed_overflows", 0),
        }
        with open(tmp_dir / MANIFEST_NAME, "w") as f:
            json.dump(manifest, f, indent=2)

        if final_dir.exists():
            shutil.rmtree(final_dir)
        os.replace(tmp_dir, final_dir)
        tmp_dir = None
    finally:
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    return final_dir


def read_manifest(results_dir):
    manifest = results_dir / MANIFEST_NAME
    if not manifest.exists():
        return None
    try:
        with open(manifest) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError, ValueError):
        log.warning("corrupt or unreadable results manifest %s", manifest)
        return None


def read_candidates(results_dir):
    cand_path = results_dir / "candidates.json"
    if not cand_path.exists():
        return None
    try:
        with open(cand_path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError, ValueError):
        log.warning("corrupt or unreadable candidates.json in %s", results_dir)
        return None


def read_verified(results_dir):
    verified_path = results_dir / "verified.json"
    if not verified_path.exists():
        return None
    try:
        with open(verified_path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError, ValueError):
        log.warning("corrupt or unreadable verified.json in %s", results_dir)
        return None


def list_results():
    """Return list of (dir, manifest) for all cached results, newest first."""
    if not RESULTS_DIR.exists():
        return []
    entries = []
    for d in sorted(RESULTS_DIR.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        manifest = read_manifest(d)
        entries.append((d, manifest))
    entries.sort(key=lambda e: (e[1] or {}).get("timestamp", ""), reverse=True)
    return entries
