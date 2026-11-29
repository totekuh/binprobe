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
"""

NORETURN_FUNCTIONS: frozenset[str] = frozenset(
    {
        # Standard C / POSIX
        "exit",
        "_exit",
        "_Exit",
        "abort",
        "_abort",
        "quick_exit",
        "thrd_exit",
        # longjmp family
        "longjmp",
        "_longjmp",
        "siglongjmp",
        "__longjmp_chk",
        # Assertion / stack-protection handlers
        "__assert_fail",
        "__assert_rtn",
        "__stack_chk_fail",
        # BSD error functions
        "err",
        "errx",
        "verr",
        "verrx",
        # Linux kernel
        "panic",
        "BUG",
    }
)


def noreturn_blocks(func) -> frozenset[int]:
    """Block IDs containing direct calls to known noreturn functions.

    A block in this set has at least one CALL whose callee is in
    ``NORETURN_FUNCTIONS``.  Its outgoing CFG edges are dead: the call
    never returns, so successor blocks are unreachable via this block.
    """
    noreturn_seqs: set[int] = set()
    for call in func.calls:
        callee = call.get("callee", "")
        if callee in NORETURN_FUNCTIONS:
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
