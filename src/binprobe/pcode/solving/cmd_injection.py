"""Command injection provenance checker (CWE-78).

Backward-slices the command argument of ``system``/``popen``/``execve`` and
reports when the arg has a non-constant origin (function parameter, CALL
return, LOAD from memory).  Does NOT decide taint — reports the data-flow
origins for analyst review.

Constant-only command strings (``system("ls -la")``) are silently skipped.
"""

from __future__ import annotations

import logging

from ..analysis.dataflow import SliceTooLarge, backward_slice
from ..ir.model import input_vn

log = logging.getLogger(__name__)

CMD_SINKS = {
    "system": 0,
    "popen": 0,
    "execve": 0,
    "execvp": 0,
    "execl": 0,
    "execlp": 0,
    "dlopen": 0,
    "wordexp": 0,
}

_RUNTIME_OPS = {"LOAD", "CALL", "CALLIND"}


def _classify_origins(func, vns):
    """Walk slice varnodes and classify non-constant origins.

    Returns a list of origin dicts and a boolean indicating whether any
    variable (non-constant) origin was found.
    """
    origins = []
    seen_sources = set()
    has_variable = False

    for vn_id in vns:
        dop = func.def_op(vn_id)
        if dop is None:
            vn_info = func.varnodes.get(vn_id, {})
            storage = vn_info.get("storage") or {}
            if storage.get("kind") == "register":
                highvar = vn_info.get("highvar", vn_id)
                source = highvar
                if source not in seen_sources:
                    seen_sources.add(source)
                    origins.append(
                        {
                            "type": "param",
                            "vn": vn_id,
                            "source": source,
                            "addr": None,
                        }
                    )
                has_variable = True
            continue

        opcode = dop.get("op")
        if opcode in _RUNTIME_OPS:
            has_variable = True
            addr = dop.get("addr")
            if opcode in ("CALL", "CALLIND"):
                callee = None
                for c in func.calls:
                    if c["seq"] == dop["seq"]:
                        callee = c.get("callee", "unknown")
                        break
                source = callee or f"CALL@{addr}"
            else:
                source = f"LOAD@{addr}"
            if source not in seen_sources:
                seen_sources.add(source)
                otype = "call_return" if opcode in ("CALL", "CALLIND") else "load"
                origins.append(
                    {
                        "type": otype,
                        "vn": vn_id,
                        "source": source,
                        "addr": addr,
                    }
                )

    return origins, has_variable


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


def _build_candidate(func, call, callee, cmd_arg_idx, origins):
    """Build a candidate dict for a command injection finding."""
    op = func.op(call["seq"])
    addr = op.get("addr") if op else None
    origin_sources = ", ".join(o["source"] for o in origins)
    return {
        "function": func.name,
        "file": func.path,
        "func_addr_hex": hex(_addr_int(func.entry)),
        "sink": callee,
        "sink_addr": _addr_int(addr),
        "guard_type": "cmd_injection",
        "z3_status": "sat",
        "z3_witness": None,
        "alloc_size": 0,
        "alloc_hex": "0x0",
        "guard_const": None,
        "guard_hex": None,
        "gap": None,
        "guard_check": f"command arg has variable origin: {origin_sources}",
        "alloc_call": "N/A",
        "alloc_line": 0,
        "guard_line": None,
        "cmp_op": None,
        "signed": False,
        "inclusive": False,
        "width_bits": 64,
        "capacity_source": "N/A",
        "capacity_confidence": "medium",
        "cmd_origins": origins,
        "path_verified": True,
    }


def check_cmd_injection(func):
    """Detect command sinks with non-constant arguments.

    Returns a list of candidate dicts for command sinks where the command
    argument derives from a runtime-variable source (function parameter,
    CALL return, or LOAD from memory).  Constant-only args are skipped.
    """
    out = []
    for call in func.calls:
        callee = call.get("callee") or ""
        if callee not in CMD_SINKS:
            continue
        cmd_arg_idx = CMD_SINKS[callee]
        args = call.get("args", [])
        if cmd_arg_idx >= len(args):
            continue
        cmd_input = args[cmd_arg_idx]
        cmd_vn = input_vn(cmd_input)
        if cmd_vn is None:
            continue
        try:
            vns, _consts = backward_slice(func, cmd_vn)
        except SliceTooLarge:
            log.debug("cmd_injection: slice too large for %s in %s", callee, func.name)
            continue
        origins, has_variable = _classify_origins(func, vns)
        if not has_variable:
            log.debug("cmd_injection: %s in %s is constant-only", callee, func.name)
            continue
        out.append(_build_candidate(func, call, callee, cmd_arg_idx, origins))
    return out
