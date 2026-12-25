"""Results management subcommands."""

import enum
import json
import logging
import shutil
from pathlib import Path

import typer

from ..confidence import Confidence
from ..results_cache import RESULTS_DIR, list_results, read_manifest, read_verified
from ..sarif import to_sarif
from . import _render


class OutputFormat(str, enum.Enum):
    json = "json"
    sarif = "sarif"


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
    hash_prefix: str = typer.Argument(..., help="SHA-256 hash (or prefix) of a cached result."),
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
    confidence: Confidence | None = typer.Option(
        None,
        "-c",
        "--confidence",
        help="Minimum confidence level (high, medium, low).",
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
    if confidence is not None:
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

    entries = [d for d in RESULTS_DIR.iterdir() if d.is_dir() and not d.name.startswith(".")]
    if not entries:
        typer.echo("no cached results")
        raise typer.Exit()

    if not force:
        typer.confirm(f"Delete {len(entries)} cached results?", abort=True)

    for entry in entries:
        shutil.rmtree(entry)
    typer.echo(f"cleared {len(entries)} results")


def _filter_confidence(verified, min_level):
    """Return a copy of verified with only findings at or above min_level."""
    filtered = Confidence.at_least(verified.get("confirmed", []), min_level)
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

    matches = [d for d in RESULTS_DIR.iterdir() if d.is_dir() and d.name.startswith(hash_prefix)]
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
    if confidence is not None and total_confirmed is not None:
        line += f" (showing {len(confirmed)} {confidence} of {total_confirmed} confirmed)"
    typer.echo(line)

    if not confirmed:
        typer.echo("no satisfiable mismatches found")
        return

    typer.echo()
    for c in confirmed:
        z = c.get("z3", {})
        guard_type = c.get("guard_type", "wrong_bound")

        if guard_type == "cmd_injection":
            _print_cmd_injection(c)
            continue

        if guard_type == "int_overflow":
            _print_int_overflow(c)
            continue

        if guard_type == "loop_copy":
            _render.finding_header(c)
            typer.echo("    type:       unbounded loop copy (CWE-120)")
            store_sz = c.get("loop_store_size", "?")
            blk = c.get("loop_block", "?")
            typer.echo(f"    loop store: {store_sz} bytes/iteration in block {blk}")
            if c.get("alloc_size"):
                typer.echo(
                    f"    capacity:   {c['alloc_hex']} ({c['alloc_size']} bytes)"
                    f" via {c['alloc_call']}"
                    f" [capacity: {c.get('capacity_confidence', '?')}]"
                )
            typer.echo(f"    guard:      {c['guard_check']}")
            typer.echo("    z3:         sat (unguarded)")
            continue

        # Default: guard-mismatch, unguarded, unguarded_stores
        _render.finding_header(c)
        _render.sink_line(c)
        _render.capacity_line(c)
        guarded = _render.guard_and_gap(c, z)
        if guarded:
            _render.guarded_example(z)
        _render.signed_note(z)
        conf = c.get("confidence")
        if conf:
            typer.echo(f"    confidence: {conf}")
        min_trig = c.get("min_trigger_value")
        if min_trig is not None:
            typer.echo(f"    min trigger: {hex(min_trig)} ({min_trig})")
        typer.echo("    z3:         sat")


def _print_cmd_injection(c):
    """Print a command injection provenance finding."""
    _render.cmd_injection_prefix(c)
    caller_tmpls = c.get("cmd_caller_templates")
    if caller_tmpls:
        typer.echo(f"    callers:    {len(caller_tmpls)} with templates")
        for ct in caller_tmpls[:5]:
            ts = ct.get("templates")
            if ts:
                typer.echo(f"      {ct['caller']}: {' + '.join(repr(t) for t in ts)}")
            else:
                typer.echo(f"      {ct['caller']}: {ct.get('template', '?')!r}")
        if len(caller_tmpls) > 5:
            typer.echo(f"      ... and {len(caller_tmpls) - 5} more")
    _render.cmd_injection_buffer_level(c)
    conf = c.get("confidence")
    if conf:
        typer.echo(f"    confidence: {conf}")
    typer.echo("    z3:         sat")


def _print_int_overflow(c):
    """Print an integer overflow in allocation finding."""
    typer.echo(f"{c['function']} @ {Path(c['file']).name}")
    typer.echo(f"    sink:       {c.get('sink', '?')}")
    typer.echo("    type:       integer overflow in allocation (CWE-190)")
    typer.echo(f"    arith:      {c.get('arith_kind', '?')}")
    const_factor = c.get("const_factor")
    if const_factor is not None:
        typer.echo(f"    factor:     {const_factor}")
    wrapped = c.get("wrapped_size")
    if wrapped is not None:
        typer.echo(f"    wrapped:    {wrapped} bytes allocated")
    typer.echo(f"    guard:      {c.get('guard_check', '?')}")
    min_trig = c.get("min_trigger_value")
    if min_trig is not None:
        typer.echo(f"    min trigger: {hex(min_trig)} ({min_trig})")
    conf = c.get("confidence")
    if conf:
        typer.echo(f"    confidence: {conf}")
    typer.echo("    z3:         sat")
