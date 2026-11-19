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


def compute_dominators(func):
    """Return ``{block_id: set(block_ids that dominate it)}``.

    ``d in dom[b]`` means every path from the entry to ``b`` passes through ``d``.
    """
    ids = list(func.blocks_by_id)
    if not ids:
        return {}
    entry = _entry_block(func)
    all_ids = set(ids)

    dom = {b: set(all_ids) for b in ids}
    dom[entry] = {entry}

    changed = True
    while changed:
        changed = False
        for b in ids:
            if b == entry:
                continue
            preds = func.blocks_by_id[b].get("pred", [])
            if preds:
                new = set(all_ids)
                for p in preds:
                    new &= dom.get(p, set(all_ids))
            else:
                # Unreachable from entry (no preds, not the entry): dominated
                # only by itself to avoid poisoning intersections elsewhere.
                new = set()
            new.add(b)
            if new != dom[b]:
                dom[b] = new
                changed = True
    return dom


class Dominators:
    """Precomputed dominator sets with a cheap ``dominates`` query."""

    def __init__(self, func):
        self._dom = compute_dominators(func)

    def dominates(self, a, b):
        """True if block ``a`` dominates block ``b`` (a == b counts)."""
        return a in self._dom.get(b, set())
