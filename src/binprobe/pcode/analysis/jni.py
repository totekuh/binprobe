"""JNI boundary awareness for managed-runtime native libraries.

When a binary exports ``Java_*`` JNI symbols, findings in native functions
called from Java may have input validation on the managed side that binprobe
cannot see.  This module detects JNI context and annotates candidates so
the finding tier and human triager can account for it.
"""

from collections import deque


def _norm_addr(s: str) -> str:
    """Normalize a hex address: strip ``0x`` prefix and leading zeros.

    Bridges ``callgraph.json`` (zero-padded, e.g. ``"00102400"``) and finding
    ``func_addr_hex`` (``"0x102400"``).  Mirrors ``call_chain._norm_addr`` but
    is kept local to avoid coupling to that module's private helper.
    """
    if not s:
        return "0"
    s = s.removeprefix("0x").removeprefix("0X")
    return s.lstrip("0") or "0"


def is_jni_binary(func_names: list[str]) -> bool:
    """True if the binary exports JNI functions (has ``Java_*`` symbols)."""
    return any(n.startswith("Java_") for n in func_names)


def is_jni_function(func_name: str) -> bool:
    """True if the function is a JNI export."""
    return func_name.startswith("Java_")


def annotate_jni_candidates(candidates: list[dict], jni_binary: bool) -> None:
    """Mark candidates with JNI boundary context.

    When the binary is a JNI library, every finding gets ``jni_binary=True``.
    Findings in ``Java_*`` exported functions also get ``jni_boundary=True``
    (which pushes finding_tier to needs-context).
    """
    if not jni_binary:
        return
    for cand in candidates:
        cand["jni_binary"] = True
        if is_jni_function(cand["function"]):
            cand["jni_boundary"] = True


def _reverse_reachable_from_jni(
    cg_callers: dict[str, set[str]],
    names: dict[str, str],
    start: str,
) -> bool:
    """BFS up the caller graph from ``start``; True if a ``Java_*`` ancestor exists.

    ``cg_callers`` maps a (normalized) callee address to the set of its
    (normalized) caller addresses.  ``names`` maps a normalized address to a
    function name.  ``start`` is a normalized address.
    """
    seen = {start}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        for caller in cg_callers.get(node, ()):
            if caller in seen:
                continue
            if is_jni_function(names.get(caller, "")):
                return True
            seen.add(caller)
            queue.append(caller)
    return False


def _callers_from_chains(candidates: list[dict]) -> tuple[dict[str, set[str]], dict[str, str]]:
    """Build a best-effort caller graph and name map from candidate ``call_chain``s.

    Each ``call_chain`` is ordered outermost-caller → ... → target, so adjacent
    entries form a caller→callee edge.  Used as a fallback when no full
    callgraph is threaded in: it still aggregates edges across *all* candidates'
    chains, catching reachability the single stored chain would miss.
    """
    cg_callers: dict[str, set[str]] = {}
    names: dict[str, str] = {}
    for cand in candidates:
        chain = cand.get("call_chain") or []
        prev_addr: str | None = None
        for entry in chain:
            addr = _norm_addr(entry.get("address", ""))
            name = entry.get("name", "")
            if name:
                names[addr] = name
            if prev_addr is not None:
                cg_callers.setdefault(addr, set()).add(prev_addr)
            prev_addr = addr
    return cg_callers, names


def propagate_jni_boundary(
    candidates: list[dict],
    callgraph: dict | None = None,
    names: dict | None = None,
) -> None:
    """Propagate ``jni_boundary`` to functions reachable from JNI exports.

    A function tagged ``jni_boundary`` is routed to the ``needs-context`` tier
    by :func:`~binprobe.pcode.analysis.finding_tier.classify_tier`.

    Reachability is decided by BFS over the **full** caller graph: a candidate
    is tagged when *any* path from a ``Java_*`` export reaches its function —
    not merely when the single stored ``call_chain`` happens to pass through an
    export.

    When ``callgraph`` (callee address → list of caller addresses, as loaded
    from ``callgraph.json``) and ``names`` (address → function name) are
    provided, the BFS runs over that graph.  When they are not threaded in
    (the current ``detector`` call site passes only ``candidates``), the graph
    is reconstructed from the aggregate of every candidate's ``call_chain`` —
    a best-effort that still beats the old single-chain membership test.  Pass
    ``callgraph``/``names`` for complete coverage.

    Must run after :func:`enrich_candidates` populates ``call_chain`` and after
    :func:`annotate_jni_candidates`.
    """
    if callgraph:
        cg_callers = {_norm_addr(k): {_norm_addr(v) for v in vs} for k, vs in callgraph.items()}
        name_map = {_norm_addr(k): v for k, v in (names or {}).items()}
    else:
        cg_callers, name_map = _callers_from_chains(candidates)

    for cand in candidates:
        if cand.get("jni_boundary"):
            continue  # already tagged (direct Java_* export)
        start = _candidate_start_addr(cand)
        if start is None:
            continue
        if _reverse_reachable_from_jni(cg_callers, name_map, start):
            cand["jni_boundary"] = True


def _candidate_start_addr(cand: dict) -> str | None:
    """Normalized address to anchor the reverse BFS for a candidate.

    Prefers ``func_addr_hex`` (always set on real candidates); falls back to the
    target (last) entry of the candidate's own ``call_chain``.  ``None`` when
    neither is available.
    """
    raw = cand.get("func_addr_hex")
    if raw:
        return _norm_addr(raw)
    chain = cand.get("call_chain") or []
    if chain:
        addr = chain[-1].get("address")
        if addr:
            return _norm_addr(addr)
    return None
