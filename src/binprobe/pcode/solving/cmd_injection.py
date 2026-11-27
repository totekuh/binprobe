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
from ..ir.model import input_const, input_vn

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
_FRAME_REGS = {"sp", "SP", "fp", "FP", "RSP", "RBP", "ESP", "EBP", "r13"}
_FMT_CALLS = {"sprintf", "snprintf", "vsnprintf", "vsprintf"}


def _same_buffer(func, vn_a, vn_b):
    """True when two varnodes resolve to the same stack location.

    Falls back to resolve_pointer only when varnode identity fails AND the
    target resolves to a stack-relative address (RSP/ESP/SP base). This
    handles the x86-64 case where snprintf dest and system arg are different
    varnodes pointing to the same stack slot via PTRSUB, without broadening
    matching for heap/param pointers on other architectures.
    """
    if vn_a == vn_b:
        return True
    if vn_a is None or vn_b is None:
        return False
    base_a, off_a = resolve_pointer(func, vn_a)
    base_b, off_b = resolve_pointer(func, vn_b)
    if base_a is None or base_a != base_b or off_a != off_b:
        return False
    storage = func.varnodes.get(vn_b, {}).get("storage") or {}
    if storage.get("kind") == "stack":
        return True
    name = (base_a or "").split("/")[-1] if base_a else ""
    return name in ("RSP", "ESP", "SP", "sp", "RSP:8", "ESP:4")


def _find_buffer_writers(func, sink_seq, buf_vn):
    """Find calls that write into the same buffer before the sink.

    For stack buffers passed to system(), the interesting data flows through
    sprintf/snprintf writing into the buffer, not through the pointer itself.
    Returns ``(origins, writer_info)`` where writer_info is
    ``(writer_seq, taint_capacity, buf_vn)`` or None.
    """
    origins = []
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
        if callee == "snprintf" and len(args) > 1:
            cap = input_const(args[1])
            if cap is not None and cap > 0:
                taint_cap = cap
        for arg in args[2:]:
            av = input_vn(arg)
            if av is None:
                continue
            dop = func.def_op(av)
            if dop is None:
                vn_info = func.varnodes.get(av, {})
                reg = (vn_info.get("storage") or {}).get("register", "")
                if reg in _FRAME_REGS:
                    continue
                source = vn_info.get("highvar", av)
                if source not in seen:
                    seen.add(source)
                    origins.append(
                        {
                            "type": "param",
                            "vn": av,
                            "source": source,
                            "addr": None,
                            "via": callee,
                        }
                    )
            elif dop.get("op") in _RUNTIME_OPS:
                addr = dop.get("addr")
                if dop.get("op") in ("CALL", "CALLIND"):
                    inner_callee = None
                    for c2 in func.calls:
                        if c2["seq"] == dop["seq"]:
                            inner_callee = c2.get("callee", "unknown")
                            break
                    source = inner_callee or f"CALL@{addr}"
                else:
                    source = f"LOAD@{addr}"
                if source not in seen:
                    seen.add(source)
                    otype = "call_return" if dop.get("op") in ("CALL", "CALLIND") else "load"
                    origins.append(
                        {
                            "type": otype,
                            "vn": av,
                            "source": source,
                            "addr": addr,
                            "via": callee,
                        }
                    )
    writer_info = (latest_writer_seq, taint_cap, buf_vn) if latest_writer_seq is not None else None
    return origins, writer_info


def _find_fmt_calls(func, sink_seq, buf_vn):
    """Report sprintf/snprintf calls that write into the buffer before the sink.

    When the fmt-call args are themselves stack buffers (not directly traceable
    to external input), report the fmt call itself as the origin so the analyst
    knows where the command string is built.
    Returns ``(origins, writer_info)`` or ``(origins, None)``.
    """
    origins = []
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
        if callee == "snprintf" and len(args) > 1:
            cap = input_const(args[1])
            if cap is not None and cap > 0:
                taint_cap = cap
        source = f"{callee}@{call.get('callee_addr', call['seq'])}"
        if source in seen:
            continue
        seen.add(source)
        arg_details = []
        for arg in args[2:]:
            av = input_vn(arg)
            if av:
                vi = func.varnodes.get(av, {})
                arg_details.append(vi.get("highvar", av))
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
    return origins, writer_info


def _classify_origins(func, vns, sink_seq=0, cmd_vn=None):
    """Walk slice varnodes and classify non-constant origins.

    Returns a list of origin dicts and a boolean indicating whether any
    variable (non-constant) origin was found.
    """
    origins = []
    seen_sources = set()
    has_variable = False
    is_stack_buf = False

    for vn_id in vns:
        dop = func.def_op(vn_id)
        if dop is None:
            vn_info = func.varnodes.get(vn_id, {})
            storage = vn_info.get("storage") or {}
            reg = storage.get("register", "")
            if reg in _FRAME_REGS:
                is_stack_buf = True
                continue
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

    writer_info = None
    if is_stack_buf and not has_variable and cmd_vn and sink_seq:
        buf_writers, w_info = _find_buffer_writers(func, sink_seq, cmd_vn)
        if buf_writers:
            origins.extend(buf_writers)
            has_variable = True
            writer_info = w_info
        elif cmd_vn and sink_seq:
            fmt_calls, f_info = _find_fmt_calls(func, sink_seq, cmd_vn)
            if fmt_calls:
                origins.extend(fmt_calls)
                has_variable = True
                writer_info = f_info

    return origins, has_variable, writer_info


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
        origins, has_variable, writer_info = _classify_origins(
            func, vns, sink_seq=call["seq"], cmd_vn=cmd_vn
        )
        if not has_variable:
            log.debug("cmd_injection: %s in %s is constant-only", callee, func.name)
            continue
        if writer_info is not None:
            from .chain_liveness import check_chain_liveness

            w_seq, t_cap, w_vn = writer_info
            if not check_chain_liveness(func, w_seq, call["seq"], w_vn, t_cap):
                log.debug("cmd_injection: chain dead for %s in %s", callee, func.name)
                continue
        out.append(_build_candidate(func, call, callee, cmd_arg_idx, origins))
    return out
