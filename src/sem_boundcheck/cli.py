"""CLI entry point for sem-boundcheck."""

import json
import sys
from pathlib import Path

import click

from . import __version__
from .cache import ensure_decomp
from .comparator import compare
from .scanner import scan
from .verifier import verify_all


def _print_report(results, symbolic_results=None):
    confirmed = results.get("confirmed", [])
    summary = results.get("summary", {})

    total = summary.get("total_candidates", 0)
    n_confirmed = summary.get("confirmed_overflows", 0)
    n_unconfirmed = summary.get("unconfirmed", 0)

    click.echo(f"\n[*] {total} candidates, {n_confirmed} satisfiable, {n_unconfirmed} unsatisfiable")

    if not confirmed:
        click.echo("[-] no satisfiable mismatches found")
        return

    sym_by_func = {}
    if symbolic_results:
        for c in symbolic_results.get("confirmed", []):
            key = (c["function"], c["alloc_size"], c["guard_const"])
            sym_by_func[key] = c.get("symbolic", {})
        for c in symbolic_results.get("unconfirmed", []):
            key = (c["function"], c["alloc_size"], c["guard_const"])
            sym_by_func[key] = c.get("symbolic", {})

    click.echo()
    for c in confirmed:
        z = c["z3"]
        click.echo(f"[+] {c['function']} @ {Path(c['file']).name}")
        click.echo(f"    allocation: {c['alloc_call']}")
        click.echo(f"    guard:      {c['guard_check']}")
        click.echo(f"    alloc size: {c['alloc_hex']} ({c['alloc_size']}B) at line {c['alloc_line']}")
        click.echo(f"    guard max:  {c['guard_hex']} ({c['guard_const']}B) at line {c['guard_line']}")
        click.echo(f"    gap:        {z['gap']}B — guard permits {z['gap']}B more than allocated")
        if z["model"] == "single_write":
            click.echo(f"    example:    write {z['data_size']}B passes guard, exceeds alloc by {z['overflow_bytes']}B")
        elif z["model"] == "multi_write":
            click.echo(f"    example:    {z['n_writes']} writes totaling {z['total']}B pass guard, "
                       f"exceed alloc by {z['overflow_bytes']}B")
        click.echo(f"    z3:         sat")

        key = (c["function"], c["alloc_size"], c["guard_const"])
        sym = sym_by_func.get(key)
        if sym:
            status = sym.get("status", "?")
            if status == "sat":
                t = sym.get("time_seconds", "?")
                n = sym.get("states_explored", "?")
                pc = sym.get("path_constraints", "?")
                click.echo(f"    symbolic:   sat — {n} states, {pc} path constraints, {t}s")
            elif status == "timeout":
                click.echo(f"    symbolic:   timeout ({sym.get('time_seconds', '?')}s)")
            elif status == "unreachable":
                click.echo(f"    symbolic:   unreachable — {sym.get('detail', '')}")
            elif status == "unsat":
                click.echo(f"    symbolic:   unsat — {sym.get('detail', '')}")
            elif status == "error":
                click.echo(f"    symbolic:   error — {sym.get('detail', '')}")


@click.command()
@click.argument("target", type=click.Path(exists=True))
@click.option("-o", "--output", type=click.Path(), default=None,
              help="Results output directory.")
@click.option("--json-output", "json_out", is_flag=True,
              help="Output JSON instead of human-readable report.")
@click.option("--rules", type=click.Path(exists=True), default=None,
              help="Custom semgrep rules directory.")
@click.option("--force-decomp", is_flag=True,
              help="Force re-decompilation even if cache is valid.")
@click.option("--symbolic", is_flag=True,
              help="Enable angr symbolic verification (requires angr).")
@click.option("--symbolic-timeout", type=int, default=120,
              help="Per-candidate timeout for symbolic execution (seconds).")
@click.version_option(version=__version__)
def main(target, output, json_out, rules, force_decomp, symbolic, symbolic_timeout):
    """Find allocation/guard mismatches in binary drivers.

    TARGET is a binary file (.ko, ELF) or directory of decompiled .c files.

    Pipeline: Ghidra decompilation -> semgrep -> comparator -> Z3 verification.
    With --symbolic: also runs angr symbolic execution on the binary.
    """
    target = Path(target).resolve()

    if output:
        results_dir = Path(output).resolve()
    else:
        results_dir = Path.cwd() / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    click.echo(f"[*] sem-boundcheck v{__version__}")
    click.echo(f"[*] target: {target}")

    # Step 1: Decompile (cached)
    decomp = None
    if target.is_dir():
        decomp = target
        click.echo("[*] target is directory, skipping decompilation")
    elif target.is_file():
        if force_decomp:
            from .cache import decompile_to_cache, hash_file
            file_hash = hash_file(target)
            click.echo(f"[*] sha256: {file_hash}")
            click.echo("[*] forced re-decompilation...")
            decomp, n = decompile_to_cache(target, file_hash)
            click.echo(f"[+] decompiled {n} functions")
        else:
            decomp, file_hash, cached, n = ensure_decomp(target)
            click.echo(f"[*] sha256: {file_hash}")
            if cached:
                click.echo(f"[+] cache hit: {n} functions")
            else:
                click.echo("[*] cache miss, decompiling...")
                click.echo(f"[+] decompiled {n} functions")
    else:
        click.echo(f"[-] error: {target} not found", err=True)
        sys.exit(1)

    # Step 2: Semgrep
    click.echo("[*] scanning with semgrep...")
    alloc_json, bounds_json, n_alloc, n_bounds = scan(decomp, results_dir, rules)
    click.echo(f"[+] {n_alloc} allocation sites, {n_bounds} bounds checks")

    # Step 3: Compare
    click.echo("[*] comparing alloc sizes vs guard constants...")
    candidates, n_allocs_parsed, n_bounds_parsed = compare(alloc_json, bounds_json)
    click.echo(f"[+] {len(candidates)} mismatch candidates")
    for c in candidates:
        click.echo(f"    {c['function']}: alloc={c['alloc_hex']} guard={c['guard_hex']} gap={c['gap']}B")

    candidates_path = results_dir / "candidates.json"
    with open(candidates_path, "w") as f:
        json.dump(candidates, f, indent=2)

    # Step 4: Z3
    click.echo("[*] verifying with z3...")
    results = verify_all(candidates)
    for c in results["confirmed"]:
        z = c["z3"]
        click.echo(f"[+] {c['function']}: sat — gap {z['gap']}B")
    for c in results["unconfirmed"]:
        click.echo(f"[-] {c['function']}: {c['z3']['status']}")

    verified_path = results_dir / "verified.json"
    with open(verified_path, "w") as f:
        json.dump(results, f, indent=2)

    # Step 5: Symbolic (optional)
    symbolic_results = None
    if symbolic:
        from .symbolic import verify_all_symbolic

        if target.is_dir():
            click.echo("[-] --symbolic requires a binary file, not a directory")
            sys.exit(1)

        z3_confirmed = results.get("confirmed", [])
        if not z3_confirmed:
            click.echo("[*] no z3-confirmed candidates, skipping symbolic verification")
        else:
            click.echo(f"[*] symbolic verification with angr ({len(z3_confirmed)} candidates, timeout={symbolic_timeout}s)...")
            symbolic_results = verify_all_symbolic(
                z3_confirmed, target, decomp, symbolic_timeout
            )

            for c in symbolic_results["confirmed"]:
                s = c["symbolic"]
                click.echo(f"[+] {c['function']}: sat (symbolic) — "
                           f"{s.get('states_explored', '?')} states, "
                           f"{s.get('path_constraints', '?')} constraints, "
                           f"{s.get('time_seconds', '?')}s")
            for c in symbolic_results["unconfirmed"]:
                s = c["symbolic"]
                click.echo(f"[-] {c['function']}: {s['status']} (symbolic) — {s.get('detail', '')}")

            sym_path = results_dir / "symbolic.json"
            with open(sym_path, "w") as f:
                json.dump(symbolic_results, f, indent=2, default=str)

    # Report
    if json_out:
        output_data = results
        if symbolic_results:
            output_data["symbolic"] = symbolic_results
        click.echo(json.dumps(output_data, indent=2, default=str))
    else:
        _print_report(results, symbolic_results)
