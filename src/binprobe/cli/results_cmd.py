"""Results management subcommands."""

import enum
import json
import logging
import shutil
from pathlib import Path

import typer


class OutputFormat(str, enum.Enum):
    json = "json"
    sarif = "sarif"


from ..results_cache import RESULTS_DIR, list_results, read_manifest, read_verified
from ..sarif import to_sarif

log = logging.getLogger(__name__)

results_app = typer.Typer(
    help="Manage cached scan results (~/.cache/binprobe/results).",
    add_completion=False,
)


@results_app.command("list")
def results_list():
    """List cached scan results."""
    entries = list_results()
    if not entries:
        typer.echo("no cached results")
        raise typer.Exit()

    for d, manifest in entries:
        if manifest:
            name = manifest.get("binary_name", "?")
            ts = manifest.get("timestamp", "?")
            if "T" in ts:
                ts = ts.split("T")[0]
            confirmed = manifest.get("n_confirmed", "?")
            candidates = manifest.get("n_candidates", "?")
            typer.echo(
                f"{d.name[:12]}  {name}  {ts}  {candidates} candidates, {confirmed} confirmed"
            )
        else:
            typer.echo(f"{d.name[:12]}  (no manifest)")

    typer.echo(f"\n{len(entries)} results")


@results_app.command("show")
def results_show(
    hash_prefix: str = typer.Argument(
        ..., help="SHA-256 hash (or prefix) of a cached result."
    ),
    fmt: OutputFormat | None = typer.Option(  # noqa: B008
        None,
        "-f",
        "--format",
        help="Output format (omit for human-readable).",
    ),
    output: str | None = typer.Option(
        None,
        "-o",
        "--output",
        help="Copy result files to this directory.",
    ),
    confidence: str | None = typer.Option(
        None,
        "-c",
        "--confidence",
        help="Filter by minimum confidence level (high, medium, low).",
    ),
):
    """Show or export a cached scan result."""
    entry = _find_entry(hash_prefix)
    if entry is None:
        raise typer.Exit(code=1)

    if output:
        out_dir = Path(output).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        copied = 0
        for f in entry.iterdir():
            if f.is_file():
                shutil.copy2(f, out_dir / f.name)
                copied += 1
        typer.echo(f"exported {copied} files to {out_dir}")
        return

    if fmt == OutputFormat.json:
        verified = read_verified(entry)
        if verified is None:
            typer.echo("no verified.json found")
            raise typer.Exit(code=1)
        typer.echo(json.dumps(verified, indent=2, default=str))
        return

    if fmt == OutputFormat.sarif:
        verified = read_verified(entry)
        if verified is None:
            typer.echo("no verified.json found")
            raise typer.Exit(code=1)
        manifest = read_manifest(entry)
        artifact_uri = manifest.get("binary") if manifest else None
        sarif = to_sarif(verified, artifact_uri=artifact_uri)
        typer.echo(json.dumps(sarif, indent=2, default=str))
        return

    verified = read_verified(entry)
    if verified is None:
        typer.echo("no verified.json found")
        raise typer.Exit(code=1)

    total_confirmed = len(verified.get("confirmed", []))
    if confidence and confidence != "all":
        verified = _filter_confidence(verified, confidence)

    manifest = read_manifest(entry)
    if manifest:
        typer.echo(f"binary: {manifest.get('binary', '?')}")
        typer.echo(f"hash:   {manifest.get('hash', '?')}")
        typer.echo(f"date:   {manifest.get('timestamp', '?')}")
        typer.echo()

    _print_verified(verified, confidence=confidence, total_confirmed=total_confirmed)


@results_app.command("clear")
def results_clear(
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Skip confirmation prompt.",
    ),
):
    """Delete all cached scan results."""
    if not RESULTS_DIR.exists():
        typer.echo("no results directory")
        raise typer.Exit()

    entries = [
        d for d in RESULTS_DIR.iterdir() if d.is_dir() and not d.name.startswith(".")
    ]
    if not entries:
        typer.echo("no cached results")
        raise typer.Exit()

    if not force:
        typer.confirm(f"Delete {len(entries)} cached results?", abort=True)

    for entry in entries:
        shutil.rmtree(entry)
    typer.echo(f"cleared {len(entries)} results")


_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


def _filter_confidence(verified, min_level):
    """Return a copy of verified with only findings at or above min_level."""
    threshold = _CONFIDENCE_RANK.get(min_level, 0)
    filtered = [
        c
        for c in verified.get("confirmed", [])
        if _CONFIDENCE_RANK.get(c.get("capacity_confidence", ""), 0) >= threshold
    ]
    result = dict(verified)
    result["confirmed"] = filtered
    if "summary" in result:
        summary = dict(result["summary"])
        summary["confirmed_overflows"] = len(filtered)
        result["summary"] = summary
    return result


def _find_entry(hash_prefix):
    """Find a single results entry by hash prefix. Returns path or None."""
    if not RESULTS_DIR.exists():
        typer.echo("no results directory")
        return None

    matches = [
        d
        for d in RESULTS_DIR.iterdir()
        if d.is_dir() and d.name.startswith(hash_prefix)
    ]
    if not matches:
        typer.echo(f"no result matching '{hash_prefix}'")
        return None
    if len(matches) > 1:
        typer.echo(f"ambiguous prefix '{hash_prefix}', matches {len(matches)} entries")
        return None

    return matches[0]


def _print_verified(verified, confidence=None, total_confirmed=None):
    """Human-readable report from a verified.json dict."""
    confirmed = verified.get("confirmed", [])
    summary = verified.get("summary", {})

    line = (
        f"{summary.get('total_candidates', 0)} candidates, "
        f"{summary.get('confirmed_overflows', 0)} satisfiable, "
        f"{summary.get('unconfirmed', 0)} unsatisfiable"
    )
    if confidence and confidence != "all" and total_confirmed is not None:
        line += f" (showing {len(confirmed)} {confidence} of {total_confirmed} confirmed)"
    typer.echo(line)

    if not confirmed:
        typer.echo("no satisfiable mismatches found")
        return

    typer.echo()
    for c in confirmed:
        z = c.get("z3", {})
        guarded = c.get("guard_type") != "none"
        typer.echo(f"{c['function']} @ {Path(c['file']).name}")
        typer.echo(f"    sink:       {c.get('sink', '?')}")
        typer.echo(
            f"    capacity:   {c['alloc_hex']} ({c['alloc_size']} bytes) via {c['alloc_call']}"
            f" [{c.get('capacity_confidence', '?')} confidence]"
        )
        typer.echo(f"    guard:      {c['guard_check']}")
        if guarded:
            typer.echo(f"    guard max:  {c['guard_hex']} ({c['guard_const']} bytes)")
            typer.echo(
                f"    gap:        {z['gap']} bytes over capacity"
            )
        typer.echo(
            f"    example:    length {z['data_size']} bytes passes guard, "
            f"exceeds capacity by {z['overflow_bytes']} bytes"
        )
        if z.get("signed_guard"):
            typer.echo(
                "    note:       signed guard — a negative length wraps to a huge copy"
            )
        typer.echo("    z3:         sat")
