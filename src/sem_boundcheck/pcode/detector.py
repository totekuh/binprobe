"""Sink-anchored overflow detection over high-pcode.

For each function:

1. find write sinks (:mod:`sinks`) and recover buffer capacity (:mod:`allocs`);
2. backward-slice each sink's length operand;
3. for every ``CBRANCH`` whose block dominates the sink block, find the compare
   it branches on and check the compare's operands share a varnode with the
   length slice — i.e. the guard actually bounds *this* length (the critical
   gotcha: the guard sits on a shared sub-term, not the length's own def-chain);
4. take the guard's bounding constant and, if it exceeds capacity, emit a
   candidate.

Nothing here is target-specific: sinks and allocators are matched by generic
libc/kernel names and the ``alloc`` substring, never by any one driver's symbols.
"""

from pathlib import Path

from .allocs import recover_capacity
from .cfg import Dominators
from .dataflow import backward_slice
from .model import Func, input_const, input_vn, op_output_vn
from .sinks import find_sinks

SIGNED_CMP = {"INT_SLESS", "INT_SLESSEQUAL"}
UNSIGNED_CMP = {"INT_LESS", "INT_LESSEQUAL"}
COMPARE_OPS = SIGNED_CMP | UNSIGNED_CMP
LE_OPS = {"INT_LESSEQUAL", "INT_SLESSEQUAL"}

# Value-arithmetic ops whose constant inputs are genuine magnitudes (a real
# comparison bound is added/subtracted/shifted into a compare operand, e.g.
# ``INT_ADD(len, 0x92a)``). We harvest guard constants only from these.
ARITH_OPS = {
    "INT_ADD",
    "INT_SUB",
    "INT_MULT",
    "INT_LEFT",
    "INT_RIGHT",
} | COMPARE_OPS

# Boundaries the guard-constant walk does not cross: memory, calls, and pointer
# arithmetic. Address immediates (COPY of a code/data pointer) and struct-field
# offsets live beyond these and must not be mistaken for a bound.
GUARD_OPAQUE = {"LOAD", "STORE", "CALL", "CALLIND", "PTRADD", "PTRSUB"}

GUARD_MIN = 16
GUARD_MAX = 0x1000000
BITMASK_FLOOR = 0xFFF00000


def _plausible_guard(value):
    return GUARD_MIN <= value <= GUARD_MAX and value < BITMASK_FLOOR


def _compare_ops_in(func, vn_set):
    """Compare ops whose output varnode lies in ``vn_set``."""
    return [
        op
        for op in func.ops
        if op.get("op") in COMPARE_OPS and op_output_vn(op) in vn_set
    ]


def _guard_const(func, cmp_op):
    """Largest plausible bounding constant on a compare's operands.

    Walks the operand def-chains but (a) stops at memory/call/pointer boundaries
    and (b) harvests a constant only when it is an input to value-arithmetic or
    the compare itself. This keeps address immediates (copied pointers) and
    struct-field offsets (pointer arithmetic) out of the bound.
    """
    start = [input_vn(i) for i in cmp_op.get("inputs", []) if input_vn(i)]
    # Harvest from the compare's own constant operands first.
    consts = set()
    for i in cmp_op.get("inputs", []):
        c = input_const(i)
        if c is not None:
            consts.add(c)

    seen = set()
    stack = list(start)
    while stack:
        vn = stack.pop()
        if vn in seen:
            continue
        seen.add(vn)
        op = func.def_op(vn)
        if op is None or op.get("op") in GUARD_OPAQUE:
            continue
        harvest = op.get("op") in ARITH_OPS
        for inp in op.get("inputs", []):
            c = input_const(inp)
            if c is not None:
                if harvest:
                    consts.add(c)
                continue
            iv = input_vn(inp)
            if iv is not None and iv not in seen:
                stack.append(iv)

    plausible = [c for c in consts if _plausible_guard(c)]
    return max(plausible) if plausible else None


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


def detect_in_func(func):
    """Return overflow candidates (candidate dicts) for one function."""
    sinks = find_sinks(func)
    if not sinks:
        return []

    alloc_seq = _alloc_seq(func)
    alloc_line = (
        _addr_int(func.op(alloc_seq).get("addr")) if alloc_seq is not None else 0
    )

    dom = Dominators(func)

    # Per-function backward-slice cache. A slice is a pure function of its start
    # varnode(s), so guard-condition and compare-operand slices — which depend
    # only on the branch, not the sink — are computed once and reused across
    # every sink instead of being recomputed S times.
    slice_cache = {}

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        cached = slice_cache.get(key)
        if cached is None:
            cached, _ = backward_slice(func, start)
            slice_cache[key] = cached
        return cached

    # Precompute, once per function and in ``func.ops`` order (the order that
    # governs which candidate wins and how many a sink yields), each CBRANCH's
    # block and the compares it branches on paired with their operand slices.
    branch_guards = []
    for op in func.ops:
        if op.get("op") != "CBRANCH":
            continue
        cbr_block = func.block_of_seq.get(op["seq"])
        if cbr_block is None:
            continue
        inputs = op.get("inputs", [])
        if len(inputs) < 2:
            continue
        cond_vn = input_vn(inputs[1])
        if cond_vn is None:
            continue
        guard_vns = sliced(cond_vn)
        compares = [
            (cmp_op, sliced([input_vn(i) for i in cmp_op.get("inputs", [])]))
            for cmp_op in _compare_ops_in(func, guard_vns)
        ]
        branch_guards.append((cbr_block, compares))

    out = []

    for sink in sinks:
        capacity, cap_source, cap_conf, cap_detail = recover_capacity(func, sink)
        if capacity is None:
            continue

        len_vns = sliced(sink.length_vn)
        sink_block = func.block_of_seq.get(sink.seq)
        if sink_block is None:
            continue

        for cbr_block, compares in branch_guards:
            if not dom.dominates(cbr_block, sink_block):
                continue
            # Pick the compare that actually bounds this length (shared varnode).
            chosen = None
            for cmp_op, operand_slice in compares:
                if operand_slice & len_vns:
                    chosen = cmp_op
                    break
            if chosen is None:
                continue

            guard_const = _guard_const(func, chosen)
            if guard_const is None:
                continue

            signed = chosen["op"] in SIGNED_CMP
            inclusive = chosen["op"] in LE_OPS
            # Effective maximum length the guard admits: an exclusive ``<`` bound
            # of K permits at most K-1. Only a max that exceeds capacity can
            # overflow, so an exclusive bound of ``capacity + 1`` (max == cap) is
            # a safe fit, not a one-byte bug.
            max_len = guard_const if inclusive else guard_const - 1
            if max_len <= capacity:
                continue
            width_bytes = sink.length_size or 4
            cand = {
                "function": func.name,
                "alloc_size": capacity,
                "alloc_hex": hex(capacity),
                "guard_const": guard_const,
                "guard_hex": hex(guard_const),
                "gap": max_len - capacity,
                "alloc_line": alloc_line,
                "guard_line": _addr_int(chosen.get("addr")),
                "alloc_call": cap_detail,
                "guard_check": (
                    f"{chosen['op']} bound {hex(guard_const)} "
                    f"{'<=' if inclusive else '<'} capacity {hex(capacity)}"
                ),
                "file": func.path,
                "func_addr_hex": hex(_addr_int(func.entry)),
                # extras for the verifier + reporting (ignored by old consumers)
                "sink": sink.callee,
                "sink_addr": _addr_int(func.op(sink.seq).get("addr")),
                "cmp_op": chosen["op"],
                "signed": signed,
                "inclusive": inclusive,
                "width_bits": width_bytes * 8,
                "capacity_source": cap_source,
                "capacity_confidence": cap_conf,
            }
            out.append(cand)

    return out


def _alloc_seq(func):
    from .allocs import find_allocations

    allocs = find_allocations(func)
    return allocs[0]["seq"] if allocs else None


def _dedup_sort(candidates):
    seen = {}
    for c in candidates:
        key = (c["function"], c["alloc_size"], c["guard_const"])
        if key not in seen:
            seen[key] = c
    out = list(seen.values())
    # High-confidence findings first (unambiguous capacity), then widest gap.
    rank = {"high": 0, "low": 1}
    out.sort(key=lambda c: (rank.get(c.get("capacity_confidence"), 2), -c["gap"]))
    return out


def _detect_file(pf):
    """Analyse one ``*.pcode.json``. Module-level so it pickles to workers.

    Returns ``(ok, n_sinks, candidates)``; ``ok`` is False for a file that could
    not be loaded (the same failures the serial loop silently skips).
    """
    try:
        func = Func.load(pf)
    except (ValueError, KeyError, OSError):
        return (False, 0, [])
    return (True, len(find_sinks(func)), detect_in_func(func))


def detect(decomp_dir, jobs=1):
    """Scan every ``*.pcode.json`` under ``decomp_dir``.

    Returns ``(candidates, n_funcs, n_sinks)``.

    ``jobs`` controls parallelism across files: 1 (default) runs serially; any
    other value fans the per-file work out over a process pool (``None``/0 ->
    one worker per CPU). Each file is independent and the final ``_dedup_sort``
    is order-independent, so the result is identical for any ``jobs``.
    """
    decomp_dir = Path(decomp_dir)
    pcode_files = sorted(decomp_dir.rglob("*.pcode.json"))

    candidates = []
    n_funcs = 0
    n_sinks = 0

    if jobs == 1:
        results = (_detect_file(pf) for pf in pcode_files)
    else:
        from concurrent.futures import ProcessPoolExecutor

        with ProcessPoolExecutor(max_workers=jobs or None) as pool:
            results = list(pool.map(_detect_file, pcode_files))

    for ok, file_sinks, file_cands in results:
        if not ok:
            continue
        n_funcs += 1
        n_sinks += file_sinks
        candidates.extend(file_cands)

    return _dedup_sort(candidates), n_funcs, n_sinks
