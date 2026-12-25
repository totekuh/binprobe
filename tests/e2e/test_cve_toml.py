"""Validate cve.toml schema — runs without ghidra or BINPROBE_CVE."""

from pathlib import Path

from .conftest import CveOutcome, tomllib

CVE_DIR = Path(__file__).parent / "cve"


def _all_toml_expects():
    """Load every [[expect]] entry from every cve.toml."""
    entries = []
    for toml_path in sorted(CVE_DIR.glob("*/cve.toml")):
        with open(toml_path, "rb") as f:
            data = tomllib.load(f)
        cve_id = data["cve"]["id"]
        for exp in data.get("expect", []):
            entries.append((toml_path, cve_id, exp))
    return entries


ALL_EXPECTS = _all_toml_expects()


def test_at_least_one_case():
    """Sanity: at least one cve.toml with [[expect]] exists."""
    assert ALL_EXPECTS, "no [[expect]] entries found in cve/ toml files"


def test_outcome_values():
    """Every [[expect]] outcome must be a valid CveOutcome member."""
    allowed = {v.value for v in CveOutcome}
    for toml_path, _cve_id, exp in ALL_EXPECTS:
        outcome = exp.get("outcome")
        assert outcome in allowed, (
            f"{toml_path.parent.name}: outcome={outcome!r} not in {sorted(allowed)}"
        )


def test_required_fields():
    """Every [[expect]] must have 'function' and 'outcome'."""
    for toml_path, _cve_id, exp in ALL_EXPECTS:
        for field in ("function", "outcome"):
            assert field in exp, f"{toml_path.parent.name}: [[expect]] missing '{field}'"
