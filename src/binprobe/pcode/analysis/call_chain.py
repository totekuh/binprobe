"""Call-chain reconstruction for findings.

Walks the callgraph from a finding's function up to entry/exported symbols,
producing the call path that makes the finding reachable.  Attached to each
candidate as ``call_chain`` for triage.
"""

import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)


def load_function_names(decomp_dir) -> dict[str, str]:
    """Load ``{address: function_name}`` from callgraph.json."""
    path = Path(decomp_dir) / "callgraph.json"
    if not path.exists():
        log.warning("callgraph.json not found in %s", decomp_dir)
        return {}
    with open(path) as f:
        cg = json.load(f)
    names: dict[str, str] = {}
    for _key, entry in cg.items():
        if not isinstance(entry, dict):
            continue
        addr = entry.get("address")
        name = entry.get("name", "")
        if addr and name:
            names[addr] = name
    return names


def build_call_chain(
    func_addr: str,
    callgraph: dict[str, list[str]],
    names: dict[str, str],
    max_depth: int = 10,
) -> list[dict[str, str]]:
    """Walk callers from ``func_addr`` to find entry-point path.

    Returns a list from outermost caller to the target function, e.g.
    ``[{"address": "...", "name": "main"}, ..., {"address": "...", "name": "vuln_func"}]``.
    When multiple callers exist, picks the first reachable path. Returns
    empty list when no callgraph or the function has no callers.
    """
    if not callgraph:
        return []

    chain = [func_addr]
    visited = {func_addr}
    current = func_addr

    for _ in range(max_depth):
        callers = callgraph.get(current, [])
        if not callers:
            break
        next_addr = None
        for c in callers:
            if c not in visited:
                next_addr = c
                break
        if next_addr is None:
            break
        visited.add(next_addr)
        chain.append(next_addr)
        current = next_addr

    chain.reverse()
    return [{"address": a, "name": names.get(a, a)} for a in chain]


def enrich_candidates(candidates, callgraph, decomp_dir, names=None):
    """Add ``call_chain`` to each candidate dict in place."""
    if not callgraph:
        return
    if names is None:
        names = load_function_names(decomp_dir)
    if not names:
        log.warning("no function names loaded, skipping call chain enrichment")
        return
    for cand in candidates:
        func_addr = cand.get("func_addr_hex", "")
        if func_addr.startswith("0x"):
            func_addr = func_addr[2:]
        chain = build_call_chain(func_addr, callgraph, names)
        if chain:
            cand["call_chain"] = chain
