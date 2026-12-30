"""Forward callgraph reachability from named entry points.

Given one or more function names the user considers attacker-reachable (e.g. a
receive handler, an ioctl dispatcher), build the set of all functions reachable
by forward call edges.  Used by the ``--entry-point`` CLI filter to suppress
findings in code the attacker cannot reach.
"""

from __future__ import annotations

import logging
from collections import deque

from .call_chain import _norm_addr, read_callgraph_json

log = logging.getLogger(__name__)


def reachable_functions(
    decomp_dir: str,
    entry_names: list[str],
) -> frozenset[str] | None:
    """Forward BFS from *entry_names*, return reachable normalized addresses.

    Returns ``None`` when the callgraph is unavailable (the caller should skip
    filtering rather than error).  Raises ``SystemExit`` when an entry-point
    name is not found in the callgraph (typo → loud failure, not silent
    no-results).
    """
    raw = read_callgraph_json(decomp_dir)
    if raw is None:
        log.warning("no callgraph.json — entry-point filter disabled")
        return None

    # Build name→addr and forward edge map (caller→set of callees).
    name_to_addr: dict[str, str] = {}
    forward: dict[str, set[str]] = {}
    for _key, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        addr = entry.get("address")
        name = entry.get("name")
        if not addr:
            continue
        norm = _norm_addr(addr)
        if name:
            name_to_addr[name] = norm
        callees = set()
        for call in entry.get("calls", []):
            ca = call.get("address")
            if ca:
                callees.add(_norm_addr(ca))
        if callees:
            forward[norm] = callees

    # Resolve entry-point names to addresses.
    seeds: set[str] = set()
    for ep in entry_names:
        addr = name_to_addr.get(ep)
        if addr is None:
            raise SystemExit(
                f"entry-point '{ep}' not found in callgraph "
                f"(available: {', '.join(sorted(name_to_addr)[:20])}...)"
            )
        seeds.add(addr)

    # BFS forward.
    visited: set[str] = set(seeds)
    queue = deque(seeds)
    while queue:
        node = queue.popleft()
        for callee in forward.get(node, ()):
            if callee not in visited:
                visited.add(callee)
                queue.append(callee)

    log.debug("entry-point BFS: %d seeds → %d reachable functions", len(seeds), len(visited))
    return frozenset(visited)
