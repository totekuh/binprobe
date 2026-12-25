"""Dominator analysis over the pcode block CFG.

The exported blocks carry ``succ``/``pred`` edges but no dominator information,
so we compute it with the classic iterative dataflow fixpoint. We only need the
dominator *sets* (not the tree), which is enough for ``dominates(a, b)``.
"""


def _entry_block(func):
    """Entry block id.

    Prefer the block whose start address is the function's entry — unambiguous
    even when the CFG has several predecessor-less blocks (unreachable stubs,
    multiple roots), where picking the first no-pred block in list order can
    root dominance at the wrong block and corrupt every query. Falls back to the
    first no-pred block, then the lowest id.
    """
    entry_addr = func.entry
    if entry_addr:
        for b in func.blocks:
            if b.get("start") == entry_addr:
                return b["block"]
    for b in func.blocks:
        if not b.get("pred"):
            return b["block"]
    return min(func.blocks_by_id) if func.blocks_by_id else None


def _reverse_postorder(func, entry):
    """Blocks in reverse-postorder from ``entry`` (iterative DFS over ``succ``).

    Processing the dominator fixpoint in this order lets predecessors settle
    before their successors, so it converges in far fewer passes. Blocks
    unreachable from the entry are appended at the end so none are dropped.
    """
    order = []
    visited = set()
    # (block, child_index) explicit stack; append to postorder when exhausted.
    stack = [(entry, 0)]
    visited.add(entry)
    while stack:
        b, i = stack.pop()
        succ = func.blocks_by_id.get(b, {}).get("succ", [])
        while i < len(succ) and (succ[i] in visited or succ[i] not in func.blocks_by_id):
            i += 1
        if i < len(succ):
            stack.append((b, i + 1))
            nxt = succ[i]
            visited.add(nxt)
            stack.append((nxt, 0))
        else:
            order.append(b)
    order.reverse()
    for b in func.blocks_by_id:
        if b not in visited:
            order.append(b)
    return order


def compute_dominators(func, dead_preds=None):
    """Return ``{block_id: set(block_ids that dominate it)}``.

    ``d in dom[b]`` means every path from the entry to ``b`` passes through ``d``.

    ``dead_preds`` is an optional set of block IDs whose outgoing edges are
    dead (e.g. blocks containing noreturn calls).  Successor blocks ignore
    these as predecessors, so dominance reflects only live control flow.
    """
    ids = list(func.blocks_by_id)
    if not ids:
        return {}
    entry = _entry_block(func)
    all_ids = set(ids)

    dom = {b: set(all_ids) for b in ids}
    dom[entry] = {entry}

    order = _reverse_postorder(func, entry)
    changed = True
    while changed:
        changed = False
        for b in order:
            if b == entry:
                continue
            preds = func.blocks_by_id[b].get("pred", [])
            if dead_preds:
                preds = [p for p in preds if p not in dead_preds]
            if preds:
                new = set(all_ids)
                for p in preds:
                    new &= dom.get(p, set(all_ids))
            else:
                # No live predecessor: either a genuine no-pred block
                # (unreachable stub) or a block whose every pred was stripped by
                # dead_preds (reachable only via a noreturn path, so also dead).
                # Both are treated the same — dominated only by themselves — to
                # avoid poisoning intersections elsewhere.
                new = set()
            new.add(b)
            if new != dom[b]:
                dom[b] = new
                changed = True
    return dom


class Dominators:
    """Precomputed dominator sets with a cheap ``dominates`` query."""

    def __init__(self, func, dead_preds=None):
        self._dom = compute_dominators(func, dead_preds=dead_preds)

    def dominates(self, a, b):
        """True if block ``a`` dominates block ``b`` (a == b counts)."""
        return a in self._dom.get(b, set())
