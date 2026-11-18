"""Run semgrep passes for allocation sites and bounds checks."""

import json
import shutil
import subprocess
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parent / "rules"


def _find_semgrep():
    path = shutil.which("semgrep")
    if not path:
        raise RuntimeError("semgrep not found in PATH")
    return path


def _run_pass(target_dir, rules_file, output_file):
    cmd = [
        _find_semgrep(),
        "--config", str(rules_file),
        "--json",
        "--no-git-ignore",
        "--quiet",
        str(target_dir),
    ]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

    if result.returncode not in (0, 1):
        raise RuntimeError(f"semgrep failed (exit {result.returncode}): {result.stderr[-500:]}")

    output = result.stdout
    if not output.strip():
        output = '{"results": []}'

    with open(output_file, "w") as f:
        f.write(output)

    data = json.loads(output)
    return len(data.get("results", []))


def scan(decomp_dir, results_dir, rules_dir=None):
    rules = Path(rules_dir) if rules_dir else RULES_DIR

    functions_dir = decomp_dir / "functions"
    if not functions_dir.is_dir():
        functions_dir = decomp_dir

    alloc_out = results_dir / "alloc_findings.json"
    bounds_out = results_dir / "bounds_findings.json"

    n_alloc = _run_pass(functions_dir, rules / "alloc_sites.yaml", alloc_out)
    n_bounds = _run_pass(functions_dir, rules / "bounds_checks.yaml", bounds_out)

    return alloc_out, bounds_out, n_alloc, n_bounds
