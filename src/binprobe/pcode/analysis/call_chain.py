"""Call-chain reconstruction for findings.

Walks the callgraph from a finding's function up to entry/exported symbols,
producing the call path that makes the finding reachable.  Attached to each
candidate as ``call_chain`` for triage.
"""

import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)


def read_callgraph_json(decomp_dir) -> dict | None:
    """Read and parse ``callgraph.json`` under *decomp_dir*.

    Single source of truth for loading the raw callgraph: every consumer
    (``callers.load_callgraph``, :func:`load_function_names`, the detector's
    template enrichment) reads the file through here, so the file I/O and
    error handling live in one place.

    Returns the parsed dict, or ``None`` when the file is missing or malformed
    (logged at WARNING for a parse/read error, silent for a missing file —
    callers decide how to report absence).

    Address normalization is intentionally NOT applied here: the interprocedural
    walk in :mod:`callers` matches addresses against ghidra-native, zero-padded
    ``func.entry`` / ``callee_addr`` values and pcode file-name prefixes, while
    :func:`load_function_names` / :func:`_normalize_callgraph` normalize for the
    candidate ``func_addr_hex`` space. Each derived view normalizes as it needs.
    """
    path = Path(decomp_dir) / "callgraph.json"
    if not path.exists():
        return None
    try:
        with open(path) as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        log.warning("failed to load callgraph: %s", path)
        return None
    return data if isinstance(data, dict) else None


def _norm_addr(s: str) -> str:
    """Normalize a hex address: strip ``0x`` prefix and leading zeros.

    This bridges the format gap between callgraph.json (zero-padded, e.g.
    ``"00102400"``) and finding ``func_addr_hex`` (``"0x102400"`` or
    ``"102400"``).
    """
    s = s.removeprefix("0x").removeprefix("0X")
    return s.lstrip("0") or "0"


def _normalize_callgraph(
    cg: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Normalize all addresses in a callgraph dict."""
    return {_norm_addr(k): [_norm_addr(v) for v in vs] for k, vs in cg.items()}


def load_function_names(decomp_dir) -> dict[str, str]:
    """Load ``{address: function_name}`` from callgraph.json.

    Keys are normalized hex addresses (no leading zeros, no ``0x`` prefix).
    """
    cg = read_callgraph_json(decomp_dir)
    if cg is None:
        log.warning("callgraph.json not found in %s", decomp_dir)
        return {}
    names: dict[str, str] = {}
    for _key, entry in cg.items():
        if not isinstance(entry, dict):
            continue
        addr = entry.get("address")
        name = entry.get("name", "")
        if addr and name:
            names[_norm_addr(addr)] = name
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

    Addresses in *callgraph* and *names* should be pre-normalized (see
    :func:`_norm_addr`).  *func_addr* is normalized internally.
    """
    if not callgraph:
        return []

    func_addr = _norm_addr(func_addr)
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
    # Normalize callgraph addresses once for all candidates.
    norm_cg = _normalize_callgraph(callgraph)
    for cand in candidates:
        func_addr = cand.get("func_addr_hex", "")
        chain = build_call_chain(func_addr, norm_cg, names)
        if chain:
            cand["call_chain"] = chain
