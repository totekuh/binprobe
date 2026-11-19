"""Sink-anchored overflow detection over high-pcode.

For each function:

1. find write sinks (:mod:`sinks`) and recover buffer capacity (:mod:`allocs`);
2. backward-slice each sink's length operand;
3. for every ``CBRANCH`` whose block dominates the sink block, encode the branch
   condition as a Z3 bitvector expression and ask: does a length exist that
   passes the guard AND exceeds capacity? (:mod:`solver`) — the solver natively
   handles direction, polarity, negation, AND/OR without a truth table;
4. if Z3 says sat, emit a candidate with the witness.

Nothing here is target-specific: sinks and allocators are matched by generic
libc/kernel names and the ``alloc`` substring, never by any one driver's symbols.
"""

from pathlib import Path

from . import solver
from .allocs import find_allocations
from .capacity import recover_capacity
from .cfg import Dominators
from .dataflow import SliceTooLarge, backward_slice
from .model import Func, input_vn, op_output_vn
from .sinks import find_sinks


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


def detect_in_func(func, sinks=None):
    """Return overflow candidates (candidate dicts) for one function.

    ``sinks`` may be passed in to avoid recomputing :func:`find_sinks`.
    """
    if sinks is None:
        sinks = find_sinks(func)
    if not sinks:
        return []

    # Computed once per function and reused across every sink (capacity recovery
    # would otherwise re-run find_allocations for each sink).
    allocs = find_allocations(func)
    alloc_line = _addr_int(func.op(allocs[0]["seq"]).get("addr")) if allocs else 0

    dom = Dominators(func)
    compare_list = solver.compare_ops(func)  # computed once (not per CBRANCH)

    # Per-function backward-slice cache. A slice is a pure function of its start
    # varnode(s), so condition and operand slices — which depend only on the
    # branch, not the sink — are computed once and reused across every sink.
    slice_cache = {}

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        cached = slice_cache.get(key)
        if cached is None:
            cached, _ = backward_slice(func, start)
            slice_cache[key] = cached
        return cached

    # Precompute, once per function and in ``func.ops`` order, each CBRANCH's
    # block, its condition, and its false/true successor blocks. Ghidra orders a
    # conditional block's out-edges ``[false, true]`` (out 0 is the condition-
    # false edge, out 1 the condition-true edge), which the exporter preserves in
    # ``succ`` — so ``succ[1]`` is entered when the condition holds.
    branches = []
    for fop in func.ops:
        if fop.get("op") != "CBRANCH":
            continue
        cbr_block = func.block_of_seq.get(fop["seq"])
        if cbr_block is None:
            continue
        inputs = fop.get("inputs", [])
        if len(inputs) < 2:
            continue
        cond_vn = input_vn(inputs[1])
        if cond_vn is None:
            continue
        succ = func.blocks_by_id.get(cbr_block, {}).get("succ", [])
        if len(succ) != 2:
            continue
        false_block, true_block = succ[0], succ[1]
        branches.append((cbr_block, false_block, true_block, cond_vn))

    out = []

    for sink in sinks:
        capacity, cap_source, cap_conf, cap_detail = recover_capacity(
            func, sink, allocs=allocs
        )
        if capacity is None:
            continue

        len_vns = sliced(sink.length_vn)
        sink_block = func.block_of_seq.get(sink.seq)
        if sink_block is None:
            continue

        width_bytes = sink.length_size or func.varnode_size(sink.length_vn)
        if not width_bytes:
            # Unknown operand width: refuse to model it rather than guess 32-bit.
            continue

        for cbr_block, false_block, true_block, cond_vn in branches:
            if not dom.dominates(cbr_block, sink_block):
                continue
            # Which edge guards the sink? (exactly one successor dominates it)
            if dom.dominates(true_block, sink_block):
                sink_on_true = True
            elif dom.dominates(false_block, sink_block):
                sink_on_true = False
            else:
                continue

            # Build the len_idx_map: for each compare reachable in the
            # condition, record which operand the length flows into.
            guard_vns = sliced(cond_vn)
            len_idx_map = {}
            best = None  # widest-gap candidate among this branch's compares
            for cmp_op in compare_list:
                if op_output_vn(cmp_op) not in guard_vns:
                    continue
                cmp_inputs = cmp_op.get("inputs", [])
                if len(cmp_inputs) < 2:
                    continue
                in0 = input_vn(cmp_inputs[0])
                in1 = input_vn(cmp_inputs[1])
                hit0 = bool(sliced([in0]) & len_vns) if in0 else False
                hit1 = bool(sliced([in1]) & len_vns) if in1 else False
                if hit0 == hit1:
                    continue  # length on neither side, or both — ambiguous
                li = 0 if hit0 else 1
                len_idx_map[(cmp_op["seq"], li)] = True

                # Ask Z3: can a length pass this guard and overflow?
                result = solver.check_guard_overflow(
                    func,
                    cmp_op,
                    li,
                    cond_vn,
                    sink_on_true,
                    capacity,
                    width_bytes * 8,
                    len_idx_map,
                )
                if result is None:
                    continue
                cand = _candidate(
                    func,
                    sink,
                    cmp_op,
                    capacity,
                    cap_source,
                    cap_conf,
                    cap_detail,
                    result,
                    width_bytes,
                    alloc_line,
                )
                if best is None or cand["gap"] > best["gap"]:
                    best = cand
            if best is not None:
                out.append(best)

    return out


def _candidate(
    func,
    sink,
    cmp_op,
    capacity,
    cap_source,
    cap_conf,
    cap_detail,
    solver_result,
    width_bytes,
    alloc_line,
):
    guard_const = solver_result["guard_const"]
    max_len = solver_result["max_len"]
    signed = solver_result["signed"]
    inclusive = solver_result["inclusive"]
    return {
        "function": func.name,
        "alloc_size": capacity,
        "alloc_hex": hex(capacity),
        "guard_const": guard_const,
        "guard_hex": hex(guard_const),
        "gap": max_len - capacity,
        "alloc_line": alloc_line,
        "guard_line": _addr_int(cmp_op.get("addr")),
        "alloc_call": cap_detail,
        "guard_check": (
            f"{cmp_op['op']} bound {hex(guard_const)} "
            f"{'<=' if inclusive else '<'} capacity {hex(capacity)}"
        ),
        "file": func.path,
        "func_addr_hex": hex(_addr_int(func.entry)),
        # Z3 proof — the solver already confirmed this overflow.
        "sink": sink.callee,
        "sink_addr": _addr_int(func.op(sink.seq).get("addr")),
        "cmp_op": solver_result["cmp_op"],
        "signed": signed,
        "inclusive": inclusive,
        "width_bits": width_bytes * 8,
        "capacity_source": cap_source,
        "capacity_confidence": cap_conf,
        "z3_status": "sat",
        "z3_witness": solver_result["witness"],
    }


def _dedup_sort(candidates):
    seen = {}
    for c in candidates:
        # Include file + function address: a plain function name is not unique
        # across files (static symbols, Ghidra default names repeat), so two
        # distinct functions could otherwise collapse to one finding.
        key = (
            c["file"],
            c["func_addr_hex"],
            c["function"],
            c["alloc_size"],
            c["guard_const"],
        )
        if key not in seen:
            seen[key] = c
    out = list(seen.values())
    # High-confidence findings first (unambiguous capacity), then widest gap.
    rank = {"high": 0, "low": 1}
    out.sort(key=lambda c: (rank.get(c.get("capacity_confidence"), 2), -c["gap"]))
    return out


def _detect_file(pf):
    """Analyse one ``*.pcode.json``. Module-level so it pickles to workers.

    Returns ``(ok, n_sinks, candidates, error)``. On failure ``ok`` is False and
    ``error`` is a ``"<path>: <Type>: <msg>"`` string — the failure is reported,
    never silently dropped (a schema bump that fails every file must not look
    like a clean scan).
    """
    try:
        func = Func.load(pf)
        sinks = find_sinks(func)
        cands = detect_in_func(func, sinks=sinks)
    except (ValueError, KeyError, OSError, SliceTooLarge) as e:
        return (False, 0, [], f"{pf}: {type(e).__name__}: {e}")
    return (True, len(sinks), cands, None)


def detect(decomp_dir, jobs=1):
    """Scan every ``*.pcode.json`` under ``decomp_dir``.

    Returns ``(candidates, n_funcs, n_sinks, failures)`` where ``failures`` is a
    list of per-file error strings (empty when all files parsed).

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
    failures = []

    if jobs == 1:
        results = (_detect_file(pf) for pf in pcode_files)
    else:
        from concurrent.futures import ProcessPoolExecutor

        with ProcessPoolExecutor(max_workers=jobs or None) as pool:
            results = list(pool.map(_detect_file, pcode_files))

    for ok, file_sinks, file_cands, error in results:
        if not ok:
            failures.append(error)
            continue
        n_funcs += 1
        n_sinks += file_sinks
        candidates.extend(file_cands)

    return _dedup_sort(candidates), n_funcs, n_sinks, failures
