"""Z3 chain liveness validation for command injection.

Verifies that tainted data written by a buffer-writer call (sprintf/snprintf)
actually survives to the reader call (system/popen/execve).  Intermediate
STORE ops or buffer-writing CALLs (memset, memcpy) to the same buffer can
overwrite the tainted bytes, killing the chain.

Pure QF_BV: free ``BitVec`` offset, range constraints, no Array sort.
"""

from __future__ import annotations

import logging
from enum import Enum

from z3 import ULE, And, BitVec, BitVecVal, Not, Or, Solver, sat

from ..analysis.pointers import resolve_pointer
from ..ir.model import input_const, input_vn

log = logging.getLogger(__name__)


class ChainResult(Enum):
    """Outcome of taint chain-liveness analysis.

    Only ``PROVEN_LIVE`` is a Z3 proof of taint survival.  ``TRIVIAL`` (no
    intervening writes, nothing to solve) and ``CONSERVATIVE`` (Z3 timeout or
    ``unknown``) keep the finding but are NOT proofs — callers must not label
    them as z3-sat.  ``DEAD`` means the chain is provably overwritten.
    """

    TRIVIAL = "trivial"  # no intervening writes — nothing to prove
    PROVEN_LIVE = "proven_live"  # Z3 returned sat — survival proven
    CONSERVATIVE = "conservative"  # Z3 timeout/unknown — kept, not proven
    DEAD = "dead"  # provably overwritten — drop finding

    @property
    def live(self) -> bool:
        """True when the finding should be kept (anything but ``DEAD``)."""
        return self is not ChainResult.DEAD


_BUF_OVERWRITERS = {
    "memset",
    "memcpy",
    "memmove",
    "strcpy",
    "strncpy",
    "sprintf",
    "snprintf",
    "vsnprintf",
    "vsprintf",
    "strscpy",
    "strlcpy",
}

# Only exact-length writers produce reliable kill ranges.  Variable-length
# writers (snprintf, vsnprintf, strlcpy, strscpy, sprintf, vsprintf) write
# *at most* the stated size; the actual length depends on the format/source
# string, so their ranges must NOT be treated as kills.
_EXACT_LENGTH_WRITERS = {"memset", "memcpy", "memmove", "strncpy"}

_CALL_SIZE_ARG: dict[str, int] = {
    "memset": 2,
    "memcpy": 2,
    "memmove": 2,
    "strncpy": 2,
    "snprintf": 1,
    "vsnprintf": 1,
    "strscpy": 2,
    "strlcpy": 2,
}


def _call_write_size(callee, args):
    """Extract constant write size from a buffer-overwriting call, or None."""
    idx = _CALL_SIZE_ARG.get(callee)
    if idx is None or idx >= len(args):
        return None
    return input_const(args[idx])


def _matches_buffer(func, dest_vn, buf_base, buf_vn):
    """True when *dest_vn* writes to the same buffer as *buf_vn*.

    Three matching strategies, in order:
    1. Varnode identity (same SSA name).
    2. resolve_pointer base match (same pointer base + plausible offset).
    3. Highvar identity (same C-level local variable).
    """
    if dest_vn == buf_vn:
        return True
    base, offset = resolve_pointer(func, dest_vn)
    if base == buf_base and isinstance(offset, int):
        return True
    hv_dest = func.highvar(dest_vn)
    hv_buf = func.highvar(buf_vn)
    if hv_dest and hv_buf and hv_dest == hv_buf and hv_dest != "UNNAMED":
        return True
    return False


def _write_offset(func, dest_vn, buf_base, buf_off):
    """Return buffer-relative offset for *dest_vn*, or None."""
    if dest_vn is None:
        return None
    base, offset = resolve_pointer(func, dest_vn)
    if base == buf_base and isinstance(offset, int):
        return offset - buf_off
    return None


def _collect_intervening_writes(func, writer_seq, sink_seq, buf_base, buf_vn, buf_off, dom=None):
    """Collect (offset, size) for writes to the buffer between writer and sink."""
    writes = []
    sink_block = func.block_of_seq.get(sink_seq) if dom is not None else None
    for seq in range(writer_seq + 1, sink_seq):
        if seq >= len(func.ops):
            break
        if dom is not None and sink_block is not None:
            write_block = func.block_of_seq.get(seq)
            if write_block is not None and not dom.dominates(write_block, sink_block):
                continue
        o = func.ops[seq]
        opc = o.get("op")

        if opc == "STORE":
            inputs = o.get("inputs", [])
            if len(inputs) >= 3:
                dest = input_vn(inputs[1])
                if dest is not None and _matches_buffer(func, dest, buf_base, buf_vn):
                    off = _write_offset(func, dest, buf_base, buf_off)
                    if off is not None and off >= 0:
                        store_size = inputs[2].get("size") or 0
                        if store_size > 0:
                            writes.append((off, store_size))

        elif opc in ("CALL", "CALLIND"):
            for call_info in func.calls:
                if call_info["seq"] != seq:
                    continue
                callee = call_info.get("callee") or ""
                if callee not in _BUF_OVERWRITERS:
                    break
                args = call_info.get("args", [])
                if not args:
                    break
                dest = input_vn(args[0])
                if dest is None:
                    break
                if not _matches_buffer(func, dest, buf_base, buf_vn):
                    break
                off = _write_offset(func, dest, buf_base, buf_off)
                if off is None or off < 0:
                    break
                if callee in _EXACT_LENGTH_WRITERS:
                    size = _call_write_size(callee, args)
                    if size is not None and size > 0:
                        writes.append((off, size))
                break

    return writes


def classify_chain_liveness(
    func, writer_seq, sink_seq, buf_vn, taint_capacity, dom=None
) -> ChainResult:
    """Classify whether tainted data survives from writer to reader.

    Returns a :class:`ChainResult` distinguishing an actual Z3 SAT proof of
    survival (``PROVEN_LIVE``) from the conservative passes that merely keep
    the finding without proving anything (``TRIVIAL``, ``CONSERVATIVE``), and
    from a proven-dead chain (``DEAD``).
    """
    if taint_capacity <= 0:
        return ChainResult.TRIVIAL

    buf_base, buf_off = resolve_pointer(func, buf_vn)
    if buf_base is None:
        buf_base = ""
    if not isinstance(buf_off, int):
        buf_off = 0

    writes = _collect_intervening_writes(
        func, writer_seq, sink_seq, buf_base, buf_vn, buf_off, dom=dom
    )
    if not writes:
        return ChainResult.TRIVIAL

    total_killed = sum(s for _, s in writes)
    if total_killed >= taint_capacity and _ranges_cover(writes, taint_capacity):
        return ChainResult.DEAD

    off = BitVec("off", 32)
    solver = Solver()
    solver.set("timeout", 2000)
    solver.add(ULE(off, BitVecVal(taint_capacity - 1, 32)))

    killed = []
    for o, s in writes:
        if o + s > taint_capacity:
            s = taint_capacity - o
        if s <= 0:
            continue
        killed.append(And(ULE(BitVecVal(o, 32), off), ULE(off, BitVecVal(o + s - 1, 32))))

    if not killed:
        return ChainResult.TRIVIAL

    solver.add(Not(Or(*killed)))
    result = solver.check()

    if result == sat:
        return ChainResult.PROVEN_LIVE
    if str(result) == "unsat":
        return ChainResult.DEAD
    return ChainResult.CONSERVATIVE


def check_chain_liveness(func, writer_seq, sink_seq, buf_vn, taint_capacity, dom=None) -> bool:
    """Backward-compatible bool wrapper over :func:`classify_chain_liveness`.

    True  — chain live (SAT), no intervening writes, or timeout.
    False — chain dead: Z3 proves ALL tainted bytes overwritten (UNSAT).
    """
    return classify_chain_liveness(
        func, writer_seq, sink_seq, buf_vn, taint_capacity, dom=dom
    ).live


def _ranges_cover(writes, capacity):
    """Fast check: do merged write ranges cover [0, capacity)?"""
    sorted_w = sorted(writes)
    covered_to = 0
    for o, s in sorted_w:
        if o > covered_to:
            return False
        end = o + s
        if end > covered_to:
            covered_to = end
        if covered_to >= capacity:
            return True
    return covered_to >= capacity
