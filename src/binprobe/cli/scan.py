"""Scan command: the main detection pipeline."""

import json
import logging
from pathlib import Path

import typer

from .. import __version__
from ..cache import ensure_decomp
from ..confidence import Confidence
from ..pcode import detect
from ..results_cache import write_results
from ..sarif import to_sarif
from ..verifier import verify_all
from . import _render

log = logging.getLogger(__name__)


def _apply_filters(candidates, confidence, min_gap):
    if confidence:
        candidates = Confidence.at_least(candidates, confidence)
    out = []
    for c in candidates:
        if min_gap is not None and c.get("gap", 0) < min_gap:
            continue
        out.append(c)
    return out


def _print_report(results, deep=False):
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
            _render.cmd_injection_prefix(c)
            caller_tmpls = c.get("cmd_caller_templates")
            if caller_tmpls:
                injectable = sum(
                    1
                    for ct in caller_tmpls
                    if "%s" in (ct.get("template") or "".join(ct.get("templates") or []))
                )
                n = len(caller_tmpls)
                if deep:
                    typer.echo(f"    callers:    {n} ({injectable} injectable)")
                    for ct in caller_tmpls[:10]:
                        ts = ct.get("templates")
                        if ts:
                            joined = " + ".join(repr(t) for t in ts)
                            typer.echo(f"      {ct['caller']}: {joined}")
                        else:
                            typer.echo(f"      {ct['caller']}: {ct.get('template', '?')!r}")
                    if n > 10:
                        typer.echo(f"      ... and {n - 10} more")
                else:
                    typer.echo(f"    callers:    {n} ({injectable} injectable, --deep)")
            _render.cmd_injection_buffer_level(c)
            continue
        if c.get("guard_type") == "loop_copy":
            _render.finding_header(c)
            typer.echo("    type:       unbounded loop copy (CWE-120)")
            store_sz = c.get("loop_store_size", "?")
            blk = c.get("loop_block", "?")
            typer.echo(f"    loop store: {store_sz} bytes/iteration in block {blk}")
            if c.get("alloc_size"):
                typer.echo(
                    f"    capacity:   {c['alloc_hex']} ({c['alloc_size']} bytes)"
                    f" via {c['alloc_call']} [capacity: {c.get('capacity_confidence', '?')}]"
                )
            typer.echo(f"    guard:      {c['guard_check']}")
            typer.echo("    z3:         sat (unguarded)")
            continue
        _render.finding_header(c)
        _render.sink_line(c)
        _render.capacity_line(c, estimated=bool(c.get("allocation_estimated")))
        guarded = _render.guard_and_gap(c, z)
        if guarded:
            _render.guarded_example(z)
        else:
            typer.echo("    example:    unbounded — attacker-controlled length, no upper bound")
        _render.signed_note(z)
        chain = c.get("call_chain")
        if chain and len(chain) > 1:
            path = " → ".join(e["name"] for e in chain)
            typer.echo(f"    call path:  {path}")
        conf = c.get("confidence")
        if conf:
            typer.echo(f"    confidence: {conf.value if hasattr(conf, 'value') else conf}")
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
    force_rescan=False,
    entry_points=None,
    deep=False,
):
    target = Path(target).resolve()

    if jobs < 0:
        log.error("--jobs must be >= 0 (0 = one worker per CPU)")
        raise typer.Exit(code=1)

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
        try:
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
        except RuntimeError as e:
            log.error("decompilation failed: %s", e)
            raise typer.Exit(code=2) from None
    else:
        log.error("target not found: %s", target)
        raise typer.Exit(code=1)

    # Check results cache before detection
    if not force_rescan and file_hash and not function:
        from ..results_cache import get_results_dir, read_candidates, read_manifest, read_verified

        rdir = get_results_dir(file_hash)
        rmeta = read_manifest(rdir)
        if rmeta and rmeta.get("binprobe_version") == __version__:
            cached_cands = read_candidates(rdir)
            cached_results = read_verified(rdir)
            if cached_cands is not None and cached_results is not None:
                log.info(
                    "results cache hit (v%s, %d candidates) — use --force-rescan to re-analyse",
                    __version__,
                    len(cached_cands),
                )
                results = cached_results
                confirmed = results.get("confirmed", [])
                if entry_points:
                    from ..pcode.analysis.call_chain import _norm_addr
                    from ..pcode.analysis.reachability import reachable_functions

                    reachable = reachable_functions(str(decomp), entry_points)
                    if reachable is not None:
                        before = len(confirmed)
                        confirmed = [
                            c
                            for c in confirmed
                            if _norm_addr(c.get("func_addr_hex", "")) in reachable
                        ]
                        log.info("entry-point filter: %d → %d confirmed", before, len(confirmed))
                if enabled_checkers:
                    confirmed = [c for c in confirmed if c.get("checker") in enabled_checkers]
                if confidence or min_gap is not None:
                    confirmed = _apply_filters(confirmed, confidence, min_gap)
                if entry_points or enabled_checkers or confidence or min_gap is not None:
                    results = {**results, "confirmed": confirmed}
                if sarif_out:
                    sarif = to_sarif(results, artifact_uri=str(target))
                    typer.echo(json.dumps(sarif, indent=2, default=str))
                elif json_out:
                    typer.echo(json.dumps(results, indent=2, default=str))
                else:
                    _print_report(results, deep=deep)
                if results.get("confirmed"):
                    raise typer.Exit(code=1)
                return

    # Step 2: Sink-anchored data-flow detection over high-pcode
    log.info("detecting overflow candidates (pcode data-flow)...")
    if entry_points:
        log.info("entry-point filter: %s", ", ".join(entry_points))
    candidates, n_funcs, n_sinks, failures = detect(
        decomp,
        jobs=jobs,
        enabled_checkers=enabled_checkers,
        function_filter=function,
        entry_points=entry_points,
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

    if min_gap is not None:
        overflow_cands = _apply_filters(overflow_cands, None, min_gap)
        log.info("%d overflow candidates after min-gap filter", len(overflow_cands))

    for c in overflow_cands:
        if c["gap"] is not None:
            gap_val = c["gap"]
            half = 1 << (c.get("width_bits", 64) - 1)
            if c.get("signed") and gap_val >= half:
                detail = f"guard={c['guard_hex']} signed bypass"
            else:
                detail = f"guard={c['guard_hex']} gap={gap_val} bytes"
        else:
            detail = "unguarded"
        log.info("  %s: capacity=%s %s", c["function"], c["alloc_hex"], detail)

    if cmd_cands:
        log.info("%d command injection findings:", len(cmd_cands))
        for c in cmd_cands:
            origins = ", ".join(o["source"] for o in c.get("cmd_origins", []))
            log.info("  %s: %s() ← %s", c["function"], c["sink"], origins)

    candidates = overflow_cands + cmd_cands

    if confidence:
        candidates = Confidence.at_least(candidates, confidence)
        log.info("%d candidates after confidence filter", len(candidates))

    # Step 3: Z3 verdict
    log.info("splitting confirmed / unconfirmed...")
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
        if file_hash is None:
            log.warning("target is a directory; results cache key is not hash-based")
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
        _print_report(results, deep=deep)

    if results.get("confirmed"):
        raise typer.Exit(code=1)
