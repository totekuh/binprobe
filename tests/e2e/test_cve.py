"""CVE ground-truth tests.

Validates binprobe's detection engine against known vulnerabilities in real
precompiled binaries. Each CVE case lives in ``cve/<CVE-ID>/`` with a
``cve.toml`` that documents the bug and specifies expected findings plus a
precompiled binary committed to VCS.

Tests call ``run_scan()`` — the top-level pipeline function — directly.
This exercises the full path: decomp caching, detection, verification, and
result storage. Results are read back from the output directory.

Skipped unless ``BINPROBE_CVE=1`` and ``ghidra-decomp`` are on PATH.
Runs inside the e2e Docker container via ``make e2e``.
"""

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[no-redef]

import pytest

from binprobe.cli.scan import run_scan

HERE = Path(__file__).parent
CVE_DIR = HERE / "cve"

_HAS_GHIDRA = shutil.which("ghidra-decomp") is not None
_ENABLED = os.environ.get("BINPROBE_CVE") == "1" and _HAS_GHIDRA

pytestmark = pytest.mark.skipif(
    not _ENABLED,
    reason="CVE suite disabled; set BINPROBE_CVE=1 with ghidra-decomp (make e2e)",
)

BUG_CLASS_TO_MODEL = {
    "unguarded_copy": "unguarded_copy",
    "guard_mismatch": "single_write",
    "store_extent": "store_extent",
    "cmd_injection": "cmd_injection",
    "int_overflow": "int_overflow",
}


def _load_cases():
    """Parse all cve.toml files, return metadata dict and expect tuples."""
    meta: dict[str, dict] = {}
    expects: list[tuple[str, dict]] = []
    for toml_path in sorted(CVE_DIR.glob("*/cve.toml")):
        with open(toml_path, "rb") as f:
            data = tomllib.load(f)
        cve_id = data["cve"]["id"]
        data["_dir"] = toml_path.parent
        meta[cve_id] = data
        for exp in data.get("expect", []):
            expects.append((cve_id, exp))
    return meta, expects


CVE_META, EXPECT_CASES = _load_cases()
EXPECT_IDS = [f"{cid}::{e['function']}" for cid, e in EXPECT_CASES]


_scan_cache: dict[str, dict] = {}


def _all_xfail(meta):
    """True when every [[expect]] in this CVE is outcome=xfail."""
    return all(e.get("outcome") == "xfail" for e in meta.get("expect", []))


@pytest.fixture(scope="session")
def cve_pipelines(tmp_path_factory):
    """Run the full binprobe pipeline on each CVE binary. Cached per session."""
    for cve_id, meta in CVE_META.items():
        if cve_id in _scan_cache:
            continue
        if _all_xfail(meta):
            continue
        binary = meta["_dir"] / meta["cve"]["binary"]
        if not binary.exists():
            raise FileNotFoundError(f"Binary not found: {binary}")
        expected_hash = meta["cve"].get("sha256")
        if expected_hash:
            actual_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                raise ValueError(
                    f"{cve_id}: binary hash mismatch\n"
                    f"  expected: {expected_hash}\n"
                    f"  actual:   {actual_hash}"
                )

        out_dir = tmp_path_factory.mktemp(f"cve_{cve_id}")
        run_scan(
            target=str(binary),
            output=str(out_dir),
            json_out=False,
            sarif_out=False,
            force_decomp=False,
            confidence=None,
            min_gap=None,
            function=None,
            jobs=0,
        )

        verified_path = out_dir / "verified.json"
        if not verified_path.exists():
            raise RuntimeError(f"run_scan produced no verified.json for {cve_id}")
        with open(verified_path) as f:
            results = json.load(f)

        confirmed_set = {c["function"] for c in results.get("confirmed", [])}
        by_func: dict[str, list] = {}
        for c in results.get("confirmed", []):
            by_func.setdefault(c["function"], []).append(c)
        _scan_cache[cve_id] = {
            "confirmed": confirmed_set,
            "confirmed_entries": by_func,
            "results": results,
        }
    return _scan_cache


def test_cases_discovered():
    """Sanity: at least one CVE case with expectations exists."""
    assert CVE_META, "no CVE cases found in cve/"
    assert EXPECT_CASES, "no [[expect]] entries found in cve.toml files"


@pytest.mark.parametrize("cve_id,expect", EXPECT_CASES, ids=EXPECT_IDS)
def test_cve_finding(cve_pipelines, cve_id, expect):
    """Assert a single expected finding from a CVE case."""
    fn = expect["function"]
    outcome = expect["outcome"]

    if outcome == "xfail":
        reason = expect.get("reason", "expected miss")
        pytest.skip(f"{cve_id}:{fn} skipped — xfail ({reason})")

    pipeline = cve_pipelines[cve_id]

    assert fn in pipeline["confirmed"], f"{cve_id}:{fn} expected confirmed overflow but not found"

    if "bug_class" in expect:
        entries = pipeline["confirmed_entries"].get(fn, [])
        expected_model = BUG_CLASS_TO_MODEL[expect["bug_class"]]
        actual_models = {e["z3"]["model"] for e in entries}
        assert expected_model in actual_models, (
            f"{cve_id}:{fn} expected {expect['bug_class']} but got models: {actual_models}"
        )
