"""CLI entry point for binprobe."""

import logging

import typer

from .. import __version__
from ..confidence import Confidence
from .cache_cmd import cache_app
from .results_cmd import results_app
from .scan import run_scan

log = logging.getLogger(__name__)


def _version_callback(value: bool):
    if value:
        typer.echo(f"binprobe {__version__}")
        raise typer.Exit()


app = typer.Typer(
    add_completion=False,
    help="Static vulnerability scanner for compiled binaries.",
)
app.add_typer(cache_app, name="cache")
app.add_typer(results_app, name="results")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False,
        "-V",
        "--version",
        help="Show version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
    verbose: bool = typer.Option(
        False,
        "-v",
        "--verbose",
        help="Enable DEBUG logging.",
    ),
):
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    if ctx.invoked_subcommand is None:
        typer.echo(f"binprobe {__version__} — run 'binprobe scan --help' or 'binprobe --help'")
        raise typer.Exit()


@app.command(name="scan")
def scan_cmd(
    target: str = typer.Argument(
        ..., help="Binary file (.ko, ELF) or directory of *.pcode.json files."
    ),
    output: str | None = typer.Option(
        None,
        "-o",
        "--output",
        help="Results output directory.",
        rich_help_panel="Output",
    ),
    json_out: bool = typer.Option(
        False,
        "--json-output",
        help="Output JSON instead of human-readable report.",
        rich_help_panel="Output",
    ),
    sarif_out: bool = typer.Option(
        False,
        "--sarif",
        help="Emit SARIF 2.1.0 (also written to results.sarif). Wins over --json-output.",
        rich_help_panel="Output",
    ),
    force_decomp: bool = typer.Option(
        False,
        "--force-decomp",
        help="Force re-decompilation even if cache is valid.",
        rich_help_panel="Decompilation",
    ),
    force_rescan: bool = typer.Option(
        False,
        "--force-rescan",
        help="Force re-detection even if cached results exist.",
        rich_help_panel="Performance",
    ),
    confidence: Confidence | None = typer.Option(
        None,
        "--confidence",
        help="Minimum confidence level (high, medium, low).",
        rich_help_panel="Filtering",
    ),
    min_gap: int | None = typer.Option(
        None,
        "--min-gap",
        help="Keep only candidates whose gap (bytes) is at least this.",
        rich_help_panel="Filtering",
    ),
    function: str | None = typer.Option(
        None,
        "--function",
        help="Scan only this function (exact name match).",
        rich_help_panel="Filtering",
    ),
    jobs: int = typer.Option(
        0,
        "--jobs",
        help="Parallel worker processes for detection (0 = one per CPU, 1 = serial).",
        rich_help_panel="Performance",
    ),
    gdt: str | None = typer.Option(
        None,
        "--gdt",
        help="Path to a Ghidra .gdt type archive (from --build-kernel-gdt).",
        rich_help_panel="Decompilation",
    ),
    checker: list[str] | None = typer.Option(
        None,
        "--checker",
        help=(
            "Run only these checkers. Available: guard-mismatch, unguarded, "
            "unguarded-store, cmd, int-overflow, loop-sink. "
            "Repeatable. Default: all."
        ),
        rich_help_panel="Filtering",
    ),
    entry_point: list[str] | None = typer.Option(
        None,
        "--entry-point",
        help=(
            "Only report findings in functions reachable from this entry point "
            "(forward callgraph walk). Repeatable. Default: report all."
        ),
        rich_help_panel="Filtering",
    ),
    deep: bool = typer.Option(
        False,
        "--deep",
        help="Show caller templates for cmd-injection wrapper functions.",
        rich_help_panel="Output",
    ),
):
    """Run the full scan pipeline: decompile, detect, verify."""
    enabled_checkers = None
    if checker:
        from binprobe.pcode.checkers import checker_names

        valid = checker_names()
        for name in checker:
            if name not in valid:
                log.error(
                    "unknown checker: %s (available: %s)",
                    name,
                    ", ".join(sorted(valid)),
                )
                raise typer.Exit(code=1)
        enabled_checkers = set(checker)
    run_scan(
        target=target,
        output=output,
        json_out=json_out,
        sarif_out=sarif_out,
        force_decomp=force_decomp,
        force_rescan=force_rescan or force_decomp,
        confidence=confidence,
        min_gap=min_gap,
        function=function,
        jobs=jobs,
        gdt=gdt,
        enabled_checkers=enabled_checkers,
        entry_points=entry_point or None,
        deep=deep,
    )
