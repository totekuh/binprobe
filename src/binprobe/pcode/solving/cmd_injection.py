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
from ..analysis.pointers import resolve_pointer
from ..candidate import Candidate
from ..ir.model import input_const, input_vn
from .helpers import addr_int

log = logging.getLogger(__name__)

CMD_SINKS = {
    "system": 0,
    "popen": 0,
    "execve": 0,
    "execvp": 0,
    "execl": 0,
    "execlp": 0,
    "wordexp": 0,
}

_RUNTIME_OPS = {"LOAD", "CALL", "CALLIND"}
_FRAME_REGS = {"sp", "SP", "fp", "FP", "RSP", "RBP", "ESP", "EBP", "r13", "r1"}
_STACK_REGS = {
    "RSP",
    "RSP:8",
    "ESP",
    "ESP:4",
    "SP",
    "sp",
    "sp:4",
    "sp:8",
    "r29",
    "r29:4",
    "r29:8",
    "r1",
    "r1:4",
}
_FMT_CALLS = {
    "sprintf",
    "snprintf",
    "vsnprintf",
    "vsprintf",
    "__snprintf_chk",
    "__sprintf_chk",
    "__vsnprintf_chk",
    "__vsprintf_chk",
}
_FMT_ARG_IDX: dict[str, int] = {
    "sprintf": 1,
    "snprintf": 2,
    "__snprintf_chk": 4,
    "__sprintf_chk": 3,
    "vsnprintf": 2,
    "vsprintf": 1,
    "__vsnprintf_chk": 4,
    "__vsprintf_chk": 3,
}
# Fmt sinks whose arg[1] is the bounded buffer capacity (the taint ceiling).
_SNPRINTF_CAP = {"snprintf", "__snprintf_chk"}


def _same_buffer(func, vn_a, vn_b):
    """True when two varnodes point to the same buffer.

    Uses varnode identity first (fast, works on all arches). Falls back to
    resolve_pointer for stack-local buffers where the same location is
    referenced through different SSA varnodes (x86-64 PTRSUB pattern).
    """
    if vn_a == vn_b:
        return True
    if vn_a is None or vn_b is None:
        return False
    base_a, off_a = resolve_pointer(func, vn_a)
    base_b, off_b = resolve_pointer(func, vn_b)
    if base_a is None or base_a != base_b or off_a != off_b:
        return False
    storage_a = func.storage(vn_a)
    if storage_a.get("kind") == "stack":
        return True
    reg = (base_a or "").split("/")[-1]
    return reg in _STACK_REGS


def _callee_at_seq(func, seq):
    """Callee name of the CALL op at *seq* (``"unknown"`` if recorded but
    unnamed), or None when no call record exists at that seq."""
    for c in func.calls:
        if c["seq"] == seq:
            return c.get("callee", "unknown")
    return None


def _classify_vn(func, vn_id, via=None):
    """Classify one varnode's data-flow origin.

    Returns ``(kind, origin)`` where *kind* is:

    * ``"frame"`` — a frame-pointer register (stack-buffer marker); origin None.
    * ``"origin"`` — a reportable variable origin dict (param/call_return/load).
    * ``"skip"`` — neither (constant-like / untracked); origin None.

    *via* annotates the origin with the writer call it was seen through.
    """
    dop = func.def_op(vn_id)
    if dop is None:
        storage = func.storage(vn_id)
        if storage.get("register", "") in _FRAME_REGS:
            return "frame", None
        if storage.get("kind") in ("register", "stack"):
            origin = {
                "type": "param",
                "vn": vn_id,
                "source": func.highvar(vn_id) or vn_id,
                "addr": None,
            }
            if via is not None:
                origin["via"] = via
            return "origin", origin
        return "skip", None

    opcode = dop.get("op")
    if opcode in _RUNTIME_OPS:
        addr = dop.get("addr")
        if opcode in ("CALL", "CALLIND"):
            otype = "call_return"
            source = _callee_at_seq(func, dop["seq"]) or f"CALL@{addr}"
        else:
            otype = "load"
            source = f"LOAD@{addr}"
        origin = {"type": otype, "vn": vn_id, "source": source, "addr": addr}
        if via is not None:
            origin["via"] = via
        return "origin", origin
    return "skip", None


def _find_writers(func, sink_seq, buf_vn, mode):
    """Walk fmt-calls (sprintf/snprintf/...) writing *buf_vn* before *sink_seq*.

    ``mode="writers"`` classifies each fmt-call's variadic args as the data
    origins (used when the command buffer is a stack local written by a
    format call).  ``mode="fmt"`` instead reports each fmt-call itself as the
    origin, listing the C-level names of its variadic args.

    Returns ``(origins, writer_info, templates)`` where ``writer_info`` is
    ``(latest_writer_seq, taint_capacity, buf_vn)`` or None.
    """
    origins = []
    templates: list[str] = []
    seen = set()
    latest_writer_seq = None
    taint_cap = 256
    for call in func.calls:
        if call["seq"] >= sink_seq:
            continue
        callee = call.get("callee") or ""
        if callee not in _FMT_CALLS:
            continue
        args = call.get("args", [])
        if not args:
            continue
        dest = input_vn(args[0])
        if not _same_buffer(func, dest, buf_vn):
            continue
        latest_writer_seq = call["seq"]
        if callee in _SNPRINTF_CAP and len(args) > 1:
            cap = input_const(args[1])
            if cap is not None and cap > 0:
                taint_cap = cap
        fmt_idx = _FMT_ARG_IDX.get(callee)
        if fmt_idx is not None and fmt_idx < len(args):
            sv = args[fmt_idx].get("string_value")
            if sv:
                templates.append(sv)
        vararg_start = (fmt_idx + 1) if fmt_idx is not None else 2
        if mode == "writers":
            for arg in args[vararg_start:]:
                av = input_vn(arg)
                if av is None:
                    continue
                kind, origin = _classify_vn(func, av, via=callee)
                if kind != "origin" or origin["source"] in seen:
                    continue
                seen.add(origin["source"])
                origins.append(origin)
        else:  # mode == "fmt"
            source = f"{callee}@{call.get('callee_addr', call['seq'])}"
            if source in seen:
                continue
            seen.add(source)
            arg_details = []
            for arg in args[vararg_start:]:
                av = input_vn(arg)
                if av:
                    arg_details.append(func.varnodes.get(av, {}).get("highvar", av))
            if not arg_details:
                continue
            origins.append(
                {
                    "type": "fmt_call",
                    "vn": dest,
                    "source": source,
                    "addr": call.get("callee_addr"),
                    "args": arg_details,
                }
            )
    writer_info = (latest_writer_seq, taint_cap, buf_vn) if latest_writer_seq is not None else None
    return origins, writer_info, templates or None


def _classify_origins(func, vns, sink_seq=0, cmd_vn=None):
    """Walk slice varnodes and classify non-constant origins.

    Returns ``(origins, has_variable, writer_info, templates)``.
    """
    origins = []
    seen_sources = set()
    has_variable = False
    is_stack_buf = False

    for vn_id in vns:
        kind, origin = _classify_vn(func, vn_id)
        if kind == "frame":
            is_stack_buf = True
            continue
        if kind == "origin":
            has_variable = True
            if origin["source"] not in seen_sources:
                seen_sources.add(origin["source"])
                origins.append(origin)

    writer_info = None
    templates = None
    if is_stack_buf and not has_variable and cmd_vn and sink_seq:
        buf_writers, w_info, tmpls = _find_writers(func, sink_seq, cmd_vn, "writers")
        if buf_writers:
            origins.extend(buf_writers)
            has_variable = True
            writer_info = w_info
            templates = tmpls
        else:
            fmt_calls, f_info, tmpls = _find_writers(func, sink_seq, cmd_vn, "fmt")
            if fmt_calls:
                origins.extend(fmt_calls)
                has_variable = True
                writer_info = f_info
                templates = tmpls

    return origins, has_variable, writer_info, templates


def _build_candidate(func, call, callee, origins, z3_status="not_applicable"):
    """Build a candidate dict for a command injection finding."""
    op = func.op(call["seq"])
    addr = op.get("addr") if op else None
    origin_sources = ", ".join(o["source"] for o in origins)
    return Candidate.from_func(
        func,
        sink_addr=addr_int(addr),
        sink=callee,
        guard_type="cmd_injection",
        z3_status=z3_status,
        guard_check=f"command arg has variable origin: {origin_sources}",
        alloc_call="N/A",
        capacity_source="N/A",
        capacity_confidence="medium",
        cmd_origins=origins,
    )


def check_cmd_injection(func, dom=None) -> list[dict]:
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
        origins, has_variable, writer_info, templates = _classify_origins(
            func, vns, sink_seq=call["seq"], cmd_vn=cmd_vn
        )
        if not has_variable:
            log.debug("cmd_injection: %s in %s is constant-only", callee, func.name)
            continue
        status = "not_applicable"
        if writer_info is not None:
            from .chain_liveness import ChainResult, classify_chain_liveness

            w_seq, t_cap, w_vn = writer_info
            result = classify_chain_liveness(func, w_seq, call["seq"], w_vn, t_cap, dom=dom)
            if not result.live:
                log.debug("cmd_injection: chain dead for %s in %s", callee, func.name)
                continue
            # Only a genuine Z3 SAT result proves taint survival; trivial
            # (no intervening writes) and conservative (timeout) passes keep
            # the finding but are NOT proofs, so they stay "not_applicable".
            if result is ChainResult.PROVEN_LIVE:
                status = "sat"
        cand = _build_candidate(func, call, callee, origins, z3_status=status)
        if templates:
            cand.cmd_templates = templates
        out.append(cand)
    return out
