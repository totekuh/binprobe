"""CLI entry point for binprobe."""

import json
import logging
import re
import sys
from pathlib import Path

import click

from . import __version__
from .cache import ensure_decomp
from .pcode import detect
from .sarif import to_sarif
from .verifier import verify_all

log = logging.getLogger(__name__)


def _apply_filters(candidates, confidence, min_gap, function):
    """Keep candidates matching every active filter (pure, testable).

    ``confidence`` matches ``capacity_confidence`` exactly, ``min_gap`` keeps
    ``gap >= min_gap``, ``function`` is a regex searched against the function
    name. A ``None`` filter is inactive.
    """
    func_re = re.compile(function) if function else None
    out = []
    for c in candidates:
        if confidence and c.get("capacity_confidence") != confidence:
            continue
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

    click.echo(
        f"\n{total} candidates, {n_confirmed} satisfiable, {n_unconfirmed} unsatisfiable"
    )

    if not confirmed:
        click.echo("no satisfiable mismatches found")
        return

    click.echo()
    for c in confirmed:
        z = c["z3"]
        guarded = c.get("guard_type") != "none"
        click.echo(f"{c['function']} @ {Path(c['file']).name}")
        if guarded:
            click.echo(f"    sink:       {c.get('sink', '?')} (length bounded by guard)")
        else:
            click.echo(f"    sink:       {c.get('sink', '?')} (no bounds check)")
        click.echo(
            f"    capacity:   {c['alloc_hex']} ({c['alloc_size']}B) via {c['alloc_call']}"
            f" [{c.get('capacity_confidence', '?')} confidence]"
        )
        click.echo(f"    guard:      {c['guard_check']}")
        if guarded:
            click.echo(f"    guard max:  {c['guard_hex']} ({c['guard_const']}B)")
            click.echo(
                f"    gap:        {z['gap']}B — guard permits {z['gap']}B more than capacity"
            )
        click.echo(
            f"    example:    length {z['data_size']}B passes guard, "
            f"exceeds capacity by {z['overflow_bytes']}B"
        )
        if z.get("signed_guard"):
            click.echo(
                "    note:       signed guard — a negative length wraps to a huge copy"
            )
        click.echo("    z3:         sat")


def _results_dir(output, target, file_hash):
    """Pick the results directory.

    ``-o`` wins. Otherwise name it after the target so runs are self-describing
    and do not clobber each other: ``<binary-stem>-<hash12>-results`` for a
    binary, ``<dirname>-results`` for a directory of pcode (no hash available).
    """
    if output:
        return Path(output).resolve()
    if file_hash:
        return Path.cwd() / f"{target.stem}-{file_hash[:12]}-results"
    return Path.cwd() / f"{target.name}-results"


@click.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "-o", "--output", type=click.Path(), default=None, help="Results output directory."
)
@click.option(
    "--json-output",
    "json_out",
    is_flag=True,
    help="Output JSON instead of human-readable report.",
)
@click.option(
    "--force-decomp",
    is_flag=True,
    help="Force re-decompilation even if cache is valid.",
)
@click.option(
    "--sarif",
    "sarif_out",
    is_flag=True,
    help="Emit SARIF 2.1.0 (also written to results.sarif). Wins over --json-output.",
)
@click.option(
    "--confidence",
    type=click.Choice(["high", "low"]),
    default=None,
    help="Keep only candidates with this capacity confidence.",
)
@click.option(
    "--min-gap",
    type=int,
    default=None,
    help="Keep only candidates whose gap (bytes) is at least this.",
)
@click.option(
    "--function",
    default=None,
    help="Keep only candidates whose function name matches this regex.",
)
@click.option(
    "--jobs",
    type=int,
    default=0,
    help="Parallel worker processes for detection (0 = one per CPU, 1 = serial).",
)
@click.option(
    "-v",
    "--verbose",
    is_flag=True,
    help="Enable DEBUG logging.",
)
@click.version_option(version=__version__)
def main(
    target,
    output,
    json_out,
    force_decomp,
    sarif_out,
    confidence,
    min_gap,
    function,
    jobs,
    verbose,
):
    """Find allocation/guard mismatches in binary drivers.

    TARGET is a binary file (.ko, ELF) or a directory of ``*.pcode.json`` files.

    Pipeline: Ghidra decompilation (high-pcode) -> sink-anchored data-flow
    detection -> Z3 verdict.
    """
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    target = Path(target).resolve()

    if jobs < 0:
        raise click.BadParameter("--jobs must be >= 0 (0 = one worker per CPU)")
    if function:
        try:
            re.compile(function)
        except re.error as e:
            raise click.BadParameter(f"--function is not a valid regex: {e}") from e

    log.info("binprobe v%s", __version__)
    log.info("target: %s", target)

    # Step 1: Decompile to high-pcode (cached)
    decomp = None
    file_hash = None
    if target.is_dir():
        decomp = target
        log.info("target is directory, skipping decompilation")
    elif target.is_file():
        if force_decomp:
            from .cache import decompile_to_cache, hash_file

            file_hash = hash_file(target)
            log.info("sha256: %s", file_hash)
            log.info("forced re-decompilation...")
            decomp, n = decompile_to_cache(target, file_hash)
            log.info("decompiled %d functions", n)
        else:
            decomp, file_hash, cached, n = ensure_decomp(target)
            log.info("sha256: %s", file_hash)
            if cached:
                log.info("cache hit: %d functions", n)
            else:
                log.info("cache miss, decompiling...")
                log.info("decompiled %d functions", n)
    else:
        log.error("target not found: %s", target)
        sys.exit(1)

    results_dir = _results_dir(output, target, file_hash)
    results_dir.mkdir(parents=True, exist_ok=True)
    log.info("results: %s", results_dir)

    # Step 2: Sink-anchored data-flow detection over high-pcode
    log.info("detecting overflow candidates (pcode data-flow)...")
    candidates, n_funcs, n_sinks, failures = detect(decomp, jobs=jobs)
    log.info(
        "%d functions, %d write sinks, %d candidates", n_funcs, n_sinks, len(candidates)
    )

    # Load/analysis failures are reported, never swallowed. A few unparseable
    # functions in a large binary are tolerated (exit 0); a scan where NOTHING
    # parsed is almost certainly broken (schema drift, bad decomp) — fail loud.
    if failures:
        log.warning("%d file(s) failed to load/analyse:", len(failures))
        for f in failures[:20]:
            log.warning("  %s", f)
        if len(failures) > 20:
            log.warning("  ... and %d more", len(failures) - 20)
        if n_funcs == 0:
            log.error("no functions analysed — aborting")
            sys.exit(2)

    if confidence or min_gap is not None or function:
        candidates = _apply_filters(candidates, confidence, min_gap, function)
        log.info("%d candidates after filter", len(candidates))

    for c in candidates:
        if c["gap"] is not None:
            detail = f"guard={c['guard_hex']} gap={c['gap']}B"
        else:
            detail = "unguarded"
        log.info("  %s: capacity=%s %s", c["function"], c["alloc_hex"], detail)

    candidates_path = results_dir / "candidates.json"
    with open(candidates_path, "w") as f:
        json.dump(candidates, f, indent=2)

    # Step 3: Z3 verdict
    log.info("verifying with z3...")
    results = verify_all(candidates)
    for c in results["confirmed"]:
        z = c["z3"]
        gap = f"gap {z['gap']}B" if z["gap"] is not None else "unguarded"
        click.echo(f"{c['function']}: sat — {gap}")
    for c in results["unconfirmed"]:
        click.echo(f"{c['function']}: {c['z3']['status']}")

    verified_path = results_dir / "verified.json"
    with open(verified_path, "w") as f:
        json.dump(results, f, indent=2)

    if sarif_out:
        sarif = to_sarif(results, artifact_uri=str(target))
        with open(results_dir / "results.sarif", "w") as f:
            json.dump(sarif, f, indent=2)

    # Report
    if sarif_out:
        click.echo(json.dumps(sarif, indent=2, default=str))
    elif json_out:
        click.echo(json.dumps(results, indent=2, default=str))
    else:
        _print_report(results)
