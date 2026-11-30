"""Scan command: the main detection pipeline."""

import json
import logging
import re
from pathlib import Path

import typer

from .. import __version__
from ..cache import ensure_decomp
from ..confidence import Confidence
from ..pcode import detect
from ..results_cache import write_results
from ..sarif import to_sarif
from ..verifier import verify_all

log = logging.getLogger(__name__)


def _apply_filters(candidates, confidence, min_gap, function):
    func_re = re.compile(function) if function else None
    if confidence:
        candidates = Confidence.at_least(candidates, confidence)
    out = []
    for c in candidates:
        if min_gap is not None and c.get("gap", 0) < min_gap:
            continue
        if func_re and not func_re.search(c.get("function", "")):
            continue
        out.append(c)
    return out


def _print_report(results):
    confirmed = results.get("confirmed", [])
    summary = results.get("summary", {})

    total = summary.get("total_candidates", 0)
    n_confirmed = summary.get("confirmed_overflows", 0)
    n_unconfirmed = summary.get("unconfirmed", 0)

    typer.echo(f"\n{total} candidates, {n_confirmed} satisfiable, {n_unconfirmed} unsatisfiable")

    if not confirmed:
        typer.echo("no satisfiable mismatches found")
        return

    typer.echo()
    for c in confirmed:
        z = c["z3"]
        if c.get("guard_type") == "cmd_injection":
            typer.echo(f"{c['function']} @ {Path(c['file']).name}")
            typer.echo(f"    sink:       {c.get('sink', '?')}()")
            typer.echo("    type:       command injection provenance (CWE-78)")
            for o in c.get("cmd_origins", []):
                via = f" via {o['via']}" if o.get("via") else ""
                args = f" args=[{', '.join(o['args'])}]" if o.get("args") else ""
                typer.echo(f"    origin:     {o['type']}: {o['source']}{via}{args}")
            typer.echo("    level:      note (manual review)")
            continue
        guarded = c.get("guard_type") != "none"
        typer.echo(f"{c['function']} @ {Path(c['file']).name}")
        typer.echo(f"    sink:       {c.get('sink', '?')}")
        est = " (estimated)" if c.get("allocation_estimated") else ""
        typer.echo(
            f"    capacity:   {c['alloc_hex']} ({c['alloc_size']} bytes) via {c['alloc_call']}"
            f" [{c.get('capacity_confidence', '?')} confidence{est}]"
        )
        typer.echo(f"    guard:      {c['guard_check']}")
        if guarded:
            typer.echo(f"    guard max:  {c['guard_hex']} ({c['guard_const']} bytes)")
            typer.echo(f"    gap:        {z['gap']} bytes over capacity")
        typer.echo(
            f"    example:    length {z['data_size']} bytes passes guard, "
            f"exceeds capacity by {z['overflow_bytes']} bytes"
        )
        if z.get("signed_guard"):
            typer.echo("    note:       signed guard — a negative length wraps to a huge copy")
        chain = c.get("call_chain")
        if chain and len(chain) > 1:
            path = " → ".join(e["name"] for e in chain)
            typer.echo(f"    call path:  {path}")
        conf = c.get("confidence")
        if conf:
            typer.echo(f"    confidence: {conf}")
        tier = c.get("finding_tier")
        if tier:
            typer.echo(f"    tier:       {tier}")
        min_trig = c.get("min_trigger_value")
        if min_trig is not None:
            typer.echo(f"    min trigger: {hex(min_trig)} ({min_trig})")
        typer.echo("    z3:         sat")


def run_scan(
    target,
    output,
    json_out,
    sarif_out,
    force_decomp,
    confidence,
    min_gap,
    function,
    jobs,
    gdt=None,
    enabled_checkers=None,
):
    target = Path(target).resolve()

    if jobs < 0:
        log.error("--jobs must be >= 0 (0 = one worker per CPU)")
        raise typer.Exit(code=1)
    if function:
        try:
            re.compile(function)
        except re.error as e:
            log.error("--function is not a valid regex: %s", e)
            raise typer.Exit(code=1) from None

    if gdt and not Path(gdt).is_file():
        log.error("--gdt file not found: %s", gdt)
        raise typer.Exit(code=1)

    log.info("binprobe v%s", __version__)
    log.info("target: %s", target)
    if gdt:
        log.info("gdt: %s", gdt)

    # Step 1: Decompile to high-pcode (cached)
    decomp = None
    file_hash = None
    if target.is_dir():
        decomp = target
        log.info("target is directory, skipping decompilation")
    elif target.is_file():
        if force_decomp:
            from ..cache import decompile_to_cache, hash_file

            file_hash = hash_file(target)
            log.info("sha256: %s", file_hash)
            log.info("forced re-decompilation...")
            decomp, n = decompile_to_cache(target, file_hash, gdt=gdt)
            log.info("decompiled %d functions", n)
        else:
            decomp, file_hash, cached, n = ensure_decomp(target, gdt=gdt)
            log.info("sha256: %s", file_hash)
            if cached:
                log.info("cache hit: %d functions", n)
            else:
                log.info("cache miss, decompiling...")
                log.info("decompiled %d functions", n)
    else:
        log.error("target not found: %s", target)
        raise typer.Exit(code=1)

    # Step 2: Sink-anchored data-flow detection over high-pcode
    log.info("detecting overflow candidates (pcode data-flow)...")
    candidates, n_funcs, n_sinks, failures = detect(
        decomp, jobs=jobs, enabled_checkers=enabled_checkers
    )
    log.info("%d functions, %d write sinks, %d candidates", n_funcs, n_sinks, len(candidates))

    if failures:
        log.warning("%d file(s) failed to load/analyse:", len(failures))
        for f in failures[:20]:
            log.warning("  %s", f)
        if len(failures) > 20:
            log.warning("  ... and %d more", len(failures) - 20)
        if n_funcs == 0:
            log.error("no functions analysed — aborting")
            raise typer.Exit(code=2)

    cmd_cands = [c for c in candidates if c.get("guard_type") == "cmd_injection"]
    overflow_cands = [c for c in candidates if c.get("guard_type") != "cmd_injection"]

    if confidence or min_gap is not None or function:
        overflow_cands = _apply_filters(overflow_cands, confidence, min_gap, function)
        log.info("%d overflow candidates after filter", len(overflow_cands))

    for c in overflow_cands:
        if c["gap"] is not None:
            detail = f"guard={c['guard_hex']} gap={c['gap']} bytes"
        else:
            detail = "unguarded"
        log.info("  %s: capacity=%s %s", c["function"], c["alloc_hex"], detail)

    if cmd_cands:
        log.info("%d command injection findings:", len(cmd_cands))
        for c in cmd_cands:
            origins = ", ".join(o["source"] for o in c.get("cmd_origins", []))
            log.info("  %s: %s() ← %s", c["function"], c["sink"], origins)

    candidates = overflow_cands + cmd_cands

    # Step 3: Z3 verdict
    log.info("verifying with z3...")
    results = verify_all(candidates)
    progress_to_stderr = json_out or sarif_out
    for c in results["confirmed"]:
        z = c["z3"]
        gap = f"gap {z['gap']} bytes" if z["gap"] is not None else "unguarded"
        typer.echo(f"{c['function']}: sat — {gap}", err=progress_to_stderr)
    for c in results["unconfirmed"]:
        typer.echo(f"{c['function']}: {c['z3']['status']}", err=progress_to_stderr)

    # Step 4: Store results
    if output:
        out_dir = Path(output).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        with open(out_dir / "candidates.json", "w") as f:
            json.dump(candidates, f, indent=2)
        with open(out_dir / "verified.json", "w") as f:
            json.dump(results, f, indent=2)
        if sarif_out:
            sarif = to_sarif(results, artifact_uri=str(target))
            with open(out_dir / "results.sarif", "w") as f:
                json.dump(sarif, f, indent=2)
        log.info("results written to %s", out_dir)
    else:
        cache_key = file_hash or target.name
        results_dir = write_results(cache_key, target, candidates, results)
        log.info("results cached at %s", results_dir)

    # Report
    if sarif_out:
        sarif = to_sarif(results, artifact_uri=str(target))
        typer.echo(json.dumps(sarif, indent=2, default=str))
    elif json_out:
        typer.echo(json.dumps(results, indent=2, default=str))
    else:
        _print_report(results)
