"""Cross-function caller lookup via callgraph.json.

Loads the binary-wide call graph emitted by ghidra-decomp and provides
caller resolution for interprocedural capacity recovery.
"""

import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)


def load_callgraph(decomp_dir):
    """Load callgraph.json, return ``{callee_addr: [caller_addr, ...]}``.

    Returns None when the file does not exist.
    """
    path = Path(decomp_dir) / "callgraph.json"
    if not path.exists():
        return None
    with open(path) as f:
        cg = json.load(f)
    by_callee: dict[str, list[str]] = {}
    for _addr, entry in cg.items():
        if not isinstance(entry, dict):
            continue
        for caller in entry.get("called_by", []):
            callee_addr = entry.get("address")
            caller_addr = caller.get("address")
            if callee_addr and caller_addr:
                by_callee.setdefault(callee_addr, []).append(caller_addr)
    log.debug("callgraph: %d functions with callers", len(by_callee))
    return by_callee


def find_caller_pcode(decomp_dir, caller_addrs):
    """Find pcode files for caller addresses. Returns ``{addr: Path}``."""
    funcs_dir = Path(decomp_dir) / "functions"
    if not funcs_dir.exists():
        return {}
    result = {}
    need = set(caller_addrs)
    for pf in funcs_dir.glob("*.pcode.json"):
        prefix = pf.name.split("_")[0]
        if prefix in need:
            result[prefix] = pf
            need.discard(prefix)
            if not need:
                break
    return result
