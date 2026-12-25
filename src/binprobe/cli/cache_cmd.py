"""Cache management subcommands."""

from __future__ import annotations

import logging
import pathlib
import re
import shutil

import typer

from ..cache import CACHE_DIR

log = logging.getLogger(__name__)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _is_decomp_entry(d: pathlib.Path) -> bool:
    """Return True if *d* looks like a decompilation cache entry (SHA-256 hash name)."""
    return d.is_dir() and bool(_SHA256_RE.match(d.name))


cache_app = typer.Typer(
    help="Manage the decompilation cache (~/.cache/binprobe).",
    add_completion=False,
)


@cache_app.command("list")
def cache_list():
    """List cached decompilations."""
    if not CACHE_DIR.exists():
        typer.echo("no cache directory")
        raise typer.Exit()

    entries = sorted(d for d in CACHE_DIR.iterdir() if _is_decomp_entry(d))
    if not entries:
        typer.echo("cache is empty")
        raise typer.Exit()

    total_size = 0
    for entry in entries:
        size = sum(f.stat().st_size for f in entry.rglob("*") if f.is_file())
        total_size += size
        n_funcs = len(list(entry.rglob("*.pcode.json")))
        typer.echo(f"{entry.name}  {n_funcs} functions  {size / 1024 / 1024:.1f}MB")

    typer.echo(f"\n{len(entries)} entries, {total_size / 1024 / 1024:.1f}MB total")


@cache_app.command("clear")
def cache_clear(
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Skip confirmation prompt.",
    ),
):
    """Delete all cached decompilations."""
    if not CACHE_DIR.exists():
        typer.echo("no cache directory")
        raise typer.Exit()

    entries = [d for d in CACHE_DIR.iterdir() if _is_decomp_entry(d)]
    if not entries:
        typer.echo("cache is empty")
        raise typer.Exit()

    if not force:
        typer.confirm(f"Delete {len(entries)} cached decompilations?", abort=True)

    for entry in entries:
        shutil.rmtree(entry)
    typer.echo(f"cleared {len(entries)} entries")


@cache_app.command("info")
def cache_info(
    hash_prefix: str = typer.Argument(..., help="SHA-256 hash (or prefix) of a cached entry."),
):
    """Show details of a cached decompilation."""
    if not CACHE_DIR.exists():
        typer.echo("no cache directory")
        raise typer.Exit(code=1)

    matches = [d for d in CACHE_DIR.iterdir() if d.is_dir() and d.name.startswith(hash_prefix)]
    if not matches:
        typer.echo(f"no cache entry matching '{hash_prefix}'")
        raise typer.Exit(code=1)
    if len(matches) > 1:
        typer.echo(f"ambiguous prefix '{hash_prefix}', matches {len(matches)} entries")
        raise typer.Exit(code=1)

    entry = matches[0]
    manifest_path = entry / "binprobe_meta.json"
    if manifest_path.exists():
        import json

        with open(manifest_path) as f:
            manifest = json.load(f)
        typer.echo(f"hash:       {manifest.get('hash', '?')}")
        typer.echo(f"binary:     {manifest.get('binary', '?')}")
        typer.echo(f"functions:  {manifest.get('n_functions', '?')}")
        typer.echo(f"algorithm:  {manifest.get('hash_algo', '?')}")
    else:
        typer.echo(f"hash: {entry.name}")
        typer.echo("manifest: missing")

    size = sum(f.stat().st_size for f in entry.rglob("*") if f.is_file())
    typer.echo(f"size:       {size / 1024 / 1024:.1f}MB")
