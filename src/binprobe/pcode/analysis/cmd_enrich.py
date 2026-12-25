"""Caller template enrichment for command injection findings.

For wrapper functions (origin: param, no same-function templates), recovers
format strings from callers via two sources:
1. Callgraph ``string_args`` — direct constant templates, zero pcode loading.
2. Buffer matching — loads caller pcode, matches snprintf/sprintf dests to the
   buffer arg passed to the wrapper via ``resolve_pointer`` base_key.
"""

from __future__ import annotations

import glob
import logging
import re

from .callers import load_func
from .pointers import resolve_pointer

log = logging.getLogger(__name__)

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


def _injection_rank(entry: dict) -> tuple[int, int]:
    """Sort key: buffer-matched first, then by %s count."""
    templates = entry.get("templates")
    if templates:
        s_count = sum(t.count("%s") for t in templates)
        return (1, s_count)
    tmpl = entry.get("template", "")
    return (0, tmpl.count("%s"))


def _param_index(origins: list[dict]) -> int | None:
    """Extract 0-based param index from cmd_origins."""
    for o in origins:
        if o.get("type") == "param":
            m = re.search(r"param_(\d+)", o.get("source", ""))
            if m:
                return int(m.group(1)) - 1
    return None


def _callgraph_key(func_addr_hex: str) -> str:
    """Convert candidate func_addr_hex to callgraph dict key."""
    return func_addr_hex.replace("0x", "").lstrip("0").zfill(8)


def _buffer_templates(caller_func, wrapper_addr, call_site, param_idx):
    """Find snprintf/sprintf templates writing to the buffer passed to wrapper."""
    try:
        target_seq = None
        buf_vn = None
        for call in caller_func.calls:
            if call.get("callee_addr") != wrapper_addr:
                continue
            op = caller_func.op(call["seq"])
            if op and op.get("addr") == call_site:
                target_seq = call["seq"]
                args = call.get("args", [])
                if param_idx < len(args):
                    buf_vn = args[param_idx].get("vn")
                break
        if target_seq is None or buf_vn is None:
            return None
        buf_key = resolve_pointer(caller_func, buf_vn)
        if buf_key[0] is None:
            return None
        templates = []
        for call in caller_func.calls:
            if call["seq"] >= target_seq:
                continue
            callee = call.get("callee", "")
            if callee not in _FMT_CALLS:
                continue
            args = call.get("args", [])
            if not args:
                continue
            dest_vn = args[0].get("vn")
            if dest_vn is None:
                continue
            dest_key = resolve_pointer(caller_func, dest_vn)
            if dest_key[0] == buf_key[0]:
                fmt_idx = _FMT_ARG_IDX.get(callee)
                if fmt_idx is not None and fmt_idx < len(args):
                    sv = args[fmt_idx].get("string_value")
                    if sv:
                        templates.append(sv)
        return templates or None
    except Exception:
        log.debug("_buffer_templates failed for wrapper %s", wrapper_addr, exc_info=True)
        return None


def enrich_cmd_templates(candidates, raw_callgraph, decomp_dir):
    """Enrich cmd-injection wrapper findings with caller templates."""
    if not raw_callgraph:
        return
    for cand in candidates:
        gt = cand.get("guard_type") if isinstance(cand, dict) else cand.guard_type
        if gt != "cmd_injection":
            continue
        ct = cand.get("cmd_templates") if isinstance(cand, dict) else cand.cmd_templates
        if ct is not None:
            continue
        origins = (cand.get("cmd_origins") if isinstance(cand, dict) else cand.cmd_origins) or []
        param_idx = _param_index(origins)
        if param_idx is None:
            continue
        func_hex = (
            cand.get("func_addr_hex", "0x0") if isinstance(cand, dict) else cand.func_addr_hex
        )
        func_name = cand.get("function", "") if isinstance(cand, dict) else cand.function
        cg_key = _callgraph_key(func_hex)
        entry = raw_callgraph.get(cg_key)
        if not entry:
            for _k, v in raw_callgraph.items():
                if v.get("name") == func_name:
                    entry = v
                    break
        if not entry:
            continue
        callers = entry.get("called_by", [])
        wrapper_addr = entry.get("address", cg_key)
        results = []
        pcode_callers = []
        for caller in callers:
            if caller.get("indirect"):
                continue
            sa = caller.get("string_args", {})
            tmpl = sa.get(str(param_idx))
            if tmpl:
                results.append({"caller": caller["name"], "template": tmpl})
            else:
                pcode_callers.append(caller)
        for caller in pcode_callers:
            addr = caller["address"]
            pcode_files = glob.glob(f"{decomp_dir}/functions/{addr}*.pcode.json")
            if not pcode_files:
                continue
            func = load_func(pcode_files[0])
            if func is None:
                continue
            tmpls = _buffer_templates(func, wrapper_addr, caller.get("call_site"), param_idx)
            if tmpls:
                results.append({"caller": caller["name"], "templates": tmpls})
        if results:
            results.sort(key=_injection_rank, reverse=True)
            if isinstance(cand, dict):
                cand["cmd_caller_templates"] = results
            else:
                cand.cmd_caller_templates = results
