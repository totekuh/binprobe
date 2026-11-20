"""Results cache keyed by binary SHA-256.

Stores scan results in ~/.cache/binprobe/results/<sha256>/.
Mirrors the decompilation cache pattern from cache.py.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

RESULTS_DIR = Path.home() / ".cache" / "binprobe" / "results"
MANIFEST_NAME = "results_meta.json"


def get_results_dir(file_hash):
    return RESULTS_DIR / file_hash


def write_results(file_hash, binary_path, candidates, verified, sarif=None):
    """Write scan results to the cache. Returns the results directory."""
    results_dir = get_results_dir(file_hash)
    results_dir.mkdir(parents=True, exist_ok=True)

    with open(results_dir / "candidates.json", "w") as f:
        json.dump(candidates, f, indent=2)

    with open(results_dir / "verified.json", "w") as f:
        json.dump(verified, f, indent=2)

    if sarif is not None:
        with open(results_dir / "results.sarif", "w") as f:
            json.dump(sarif, f, indent=2)

    summary = verified.get("summary", {})
    manifest = {
        "hash": file_hash,
        "binary": str(binary_path) if binary_path else None,
        "binary_name": binary_path.name if binary_path else None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "n_candidates": summary.get("total_candidates", len(candidates)),
        "n_confirmed": summary.get("confirmed_overflows", 0),
    }
    with open(results_dir / MANIFEST_NAME, "w") as f:
        json.dump(manifest, f, indent=2)

    return results_dir


def read_manifest(results_dir):
    manifest = results_dir / MANIFEST_NAME
    if not manifest.exists():
        return None
    try:
        with open(manifest) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        log.warning("corrupt or unreadable results manifest %s", manifest)
        return None


def read_verified(results_dir):
    verified_path = results_dir / "verified.json"
    if not verified_path.exists():
        return None
    try:
        with open(verified_path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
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
