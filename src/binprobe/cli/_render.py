"""Shared finding-rendering helpers for the CLI.

Both ``scan._print_report`` and ``results_cmd._print_verified`` render the same
finding blocks (header / sink / capacity / guard / gap / example / signed note
and the command-injection prefix). These helpers are the single source of those
lines so the two reports stay byte-identical. Report-specific trailers (call
path, tier, confidence formatting, ``--deep`` caller lists) stay in each caller.
"""

from pathlib import Path

import typer


def finding_header(c):
    """``function @ file`` title line."""
    typer.echo(f"{c['function']} @ {Path(c['file']).name}")


def sink_line(c):
    """Plain ``sink:`` line (overflow findings)."""
    typer.echo(f"    sink:       {c.get('sink', '?')}")


def capacity_line(c, *, estimated=False):
    """Buffer capacity line; ``estimated`` appends the ``(estimated)`` marker."""
    est = " (estimated)" if estimated else ""
    typer.echo(
        f"    capacity:   {c['alloc_hex']} ({c['alloc_size']} bytes) via {c['alloc_call']}"
        f" [capacity: {c.get('capacity_confidence', '?')}{est}]"
    )


def guard_and_gap(c, z):
    """Echo the ``guard:`` line and, when guarded, ``guard max`` + ``gap``.

    Returns whether the finding is guarded, so callers can render the example.
    """
    guarded = c.get("guard_type") != "none"
    typer.echo(f"    guard:      {c['guard_check']}")
    if guarded:
        typer.echo(f"    guard max:  {c['guard_hex']} ({c['guard_const']} bytes)")
        gap_val = z["gap"]
        half = 1 << (c.get("width_bits", 64) - 1)
        if c.get("signed") and gap_val is not None and gap_val >= half:
            typer.echo("    gap:        signed bypass (admits full signed range)")
        else:
            typer.echo(f"    gap:        {gap_val} bytes over capacity")
    return guarded


def guarded_example(z):
    """The ``example:`` line for a guarded (bounded) finding."""
    typer.echo(
        f"    example:    length {z['data_size']} bytes passes guard, "
        f"exceeds capacity by {z['overflow_bytes']} bytes"
    )


def signed_note(z):
    """Optional signed-guard note."""
    if z.get("signed_guard"):
        typer.echo("    note:       signed guard — a negative length wraps to a huge copy")


def cmd_injection_prefix(c):
    """Header through the origins/template block of a cmd-injection finding."""
    finding_header(c)
    typer.echo(f"    address:    {c.get('func_addr_hex', '?')}")
    typer.echo(f"    sink:       {c.get('sink', '?')}()")
    typer.echo("    type:       command injection provenance (CWE-78)")
    for o in c.get("cmd_origins", []):
        via = f" via {o['via']}" if o.get("via") else ""
        args = f" args=[{', '.join(o['args'])}]" if o.get("args") else ""
        typer.echo(f"    origin:     {o['type']}: {o['source']}{via}{args}")
    templates = c.get("cmd_templates")
    if templates:
        typer.echo(f"    template:   {' + '.join(repr(t) for t in templates)}")


def cmd_injection_buffer_level(c):
    """Optional buffer-size line plus the fixed ``level:`` note."""
    tc = c.get("taint_capacity")
    if tc is not None:
        typer.echo(f"    buffer:     {tc} bytes")
    typer.echo("    level:      note (manual review)")
