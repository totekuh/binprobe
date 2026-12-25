"""Noreturn function modeling for path pruning.

Functions like ``longjmp``, ``exit``, and ``abort`` never return to their
caller.  Ghidra's decompiler does not always annotate these as noreturn, so
the emitted CFG carries fall-through successor edges from blocks containing
such calls.  Those phantom edges break dominator analysis: a guard that
checks a condition and calls longjmp on failure appears not to dominate the
post-guard code, because the longjmp block's fall-through provides an
alternative path.

This module identifies blocks containing noreturn calls and reports them so
the dominator computation can ignore their outgoing edges.

Primary source: ``has_no_return`` flag on each call record, exported by
ghidra-decomp >= 1.6.2 from Ghidra's ``Function.hasNoReturn()``.  Covers
all functions Ghidra recognizes as noreturn — vendor wrappers, trap
sequences, architecture-specific paths — without maintaining a name list.
"""


def noreturn_blocks(func) -> frozenset[int]:
    """Block IDs containing direct calls to noreturn functions.

    A block in this set has at least one CALL whose callee Ghidra flags
    as noreturn (``has_no_return`` in the pcode call record).  Its outgoing
    CFG edges are dead: the call never returns, so successor blocks are
    unreachable via this block.
    """
    noreturn_seqs: set[int] = set()
    for call in func.calls:
        if call.get("has_no_return"):
            seq = call.get("seq")
            if seq is not None:
                noreturn_seqs.add(seq)
    if not noreturn_seqs:
        return frozenset()
    dead: set[int] = set()
    for seq in noreturn_seqs:
        block = func.block_of_seq.get(seq)
        if block is not None:
            dead.add(block)
    return frozenset(dead)
