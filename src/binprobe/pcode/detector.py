"""Sink-anchored overflow detection over high-pcode.

For each function:

1. find write sinks (:mod:`sinks`) and recover buffer capacity (:mod:`allocs`);
2. backward-slice each sink's length operand;
3. run each registered checker (:mod:`checkers`) against the sink — the first one
   that fires wins (more specific checkers go first);
4. collect and deduplicate candidates.

Checkers are pluggable: ``SolverGuardChecker`` (Z3-based, proves wrong-bound
guards) and ``UnguardedCopyChecker`` (no branch constrains the length at all).
Adding a new detection strategy = write a Checker subclass, append to CHECKERS.

Nothing here is target-specific: sinks and allocators are matched by generic
libc/kernel names and the ``alloc`` substring, never by any one driver's symbols.
"""

import logging
from pathlib import Path

from ..confidence import Confidence
from .analysis.alloc_map import load_field_caps
from .analysis.allocs import find_allocations
from .analysis.callers import load_callgraph
from .analysis.capacity import recover_capacity
from .analysis.checkers import SinkContext, run_checkers
from .analysis.dataflow import SliceTooLarge, backward_slice
from .analysis.sinks import find_sinks
from .ir.cfg import Dominators
from .ir.model import Func, input_vn
from .solving.cmd_injection import check_cmd_injection
from .solving.path_verify import verify_path
from .solving.solver import SolverGuardChecker, compare_ops
from .solving.store_extent import check_store_extent
from .solving.unguarded import UnguardedCopyChecker
from .solving.unguarded_stores import check_unguarded_stores

log = logging.getLogger(__name__)

# Checkers run in order; first one that returns candidates wins.
# SolverGuardChecker is more specific (wrong bound) than UnguardedCopyChecker
# (no bound at all), so it goes first.
CHECKERS = [SolverGuardChecker(), UnguardedCopyChecker()]


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


def detect_in_func(func, sinks=None, global_field_caps=None, caller_ctx=None, struct_map=None):
    """Return overflow candidates (candidate dicts) for one function.

    ``sinks`` may be passed in to avoid recomputing :func:`find_sinks`.
    ``global_field_caps`` is the cross-function field→capacity map from
    ``alloc_map.json`` (None when unavailable).
    ``caller_ctx`` carries callgraph + decomp_dir for interprocedural capacity.
    """
    if sinks is None:
        sinks = find_sinks(func)

    out = []

    if not sinks:
        out = []
        extent_cands = check_store_extent(func)
        for c in extent_cands:
            c["path_verified"] = True
        out.extend(extent_cands)
        ug_store_cands = check_unguarded_stores(func, struct_map, global_field_caps)
        for c in ug_store_cands:
            c["path_verified"] = True
        out.extend(ug_store_cands)
        out.extend(check_cmd_injection(func))
        return out

    # Computed once per function and reused across every sink.
    allocs = find_allocations(func)
    alloc_line = _addr_int(func.op(allocs[0]["seq"]).get("addr")) if allocs else 0

    dom = Dominators(func)
    cmp_list = compare_ops(func)

    # Per-function backward-slice cache.
    slice_cache = {}

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        cached = slice_cache.get(key)
        if cached is None:
            cached, _ = backward_slice(func, start)
            slice_cache[key] = cached
        return cached

    # Precompute CBRANCH info once per function.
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

    for sink in sinks:
        capacity, cap_source, cap_conf, cap_detail = recover_capacity(
            func,
            sink,
            allocs=allocs,
            global_field_caps=global_field_caps,
            caller_ctx=caller_ctx,
        )
        if capacity is None:
            continue

        len_vns = sliced(sink.length_vn)
        sink_block = func.block_of_seq.get(sink.seq)
        if sink_block is None:
            continue

        width_bytes = sink.length_size or func.varnode_size(sink.length_vn)
        if not width_bytes:
            continue

        ctx = SinkContext(
            func=func,
            sink=sink,
            capacity=capacity,
            cap_source=cap_source,
            cap_conf=cap_conf,
            cap_detail=cap_detail,
            len_vns=len_vns,
            sink_block=sink_block,
            width_bytes=width_bytes,
            branches=branches,
            dom=dom,
            sliced=sliced,
            compare_list=cmp_list,
            alloc_line=alloc_line,
            length_multiplier=sink.length_multiplier,
        )
        candidates = run_checkers(CHECKERS, ctx)
        for cand in candidates:
            pv = verify_path(func, sink, capacity, width_bytes * 8)
            if pv is False:
                log.debug("path verify UNSAT, dropping %s/%s", func.name, sink.callee)
                continue
            cand["path_verified"] = pv is True
            out.append(cand)

    extent_cands = check_store_extent(func)
    for c in extent_cands:
        c["path_verified"] = True
    out.extend(extent_cands)

    ug_store_cands = check_unguarded_stores(func, struct_map, global_field_caps)
    for c in ug_store_cands:
        c["path_verified"] = True
    out.extend(ug_store_cands)

    out.extend(check_cmd_injection(func))

    return out


def _dedup_sort(candidates):
    seen = {}
    for c in candidates:
        key = (
            c["file"],
            c["func_addr_hex"],
            c["function"],
            c["alloc_size"],
            c.get("guard_const"),
            c.get("guard_type", "wrong_bound"),
        )
        if key not in seen:
            seen[key] = c
        else:
            log.debug("dedup: dropped duplicate %s/%s", c["function"], c.get("sink", "?"))
    out = list(seen.values())

    def sort_key(c):
        conf = -Confidence.rank(c.get("capacity_confidence", ""))
        gap = c.get("gap")
        # Unguarded findings have gap=None; sort them after wrong-bound.
        return (conf, 0 if gap is None else 1, -(gap or 0))

    out.sort(key=sort_key)
    return out


_global_field_caps = None
_global_caller_ctx = None
_global_struct_map = None


def _detect_file(pf):
    """Analyse one ``*.pcode.json``. Module-level so it pickles to workers."""
    try:
        func = Func.load(pf)
        sinks = find_sinks(func)
        ctx = None
        if _global_caller_ctx is not None:
            ctx = {**_global_caller_ctx, "func_addr": func.entry}
        cands = detect_in_func(
            func,
            sinks=sinks,
            global_field_caps=_global_field_caps,
            caller_ctx=ctx,
            struct_map=_global_struct_map,
        )
    except (ValueError, KeyError, OSError, SliceTooLarge) as e:
        log.debug("failed to analyse %s: %s: %s", pf, type(e).__name__, e)
        return (False, 0, [], f"{pf}: {type(e).__name__}: {e}")
    except Exception as e:
        log.warning("unexpected error analysing %s: %s: %s", pf, type(e).__name__, e)
        return (False, 0, [], f"{pf}: {type(e).__name__}: {e}")
    log.debug("%s: %d sinks, %d candidates", pf, len(sinks), len(cands))
    return (True, len(sinks), cands, None)


def detect(decomp_dir, jobs=1):
    """Scan every ``*.pcode.json`` under ``decomp_dir``.

    Returns ``(candidates, n_funcs, n_sinks, failures)``.
    """
    global _global_field_caps, _global_caller_ctx, _global_struct_map  # noqa: PLW0603

    decomp_dir = Path(decomp_dir)
    _global_field_caps = load_field_caps(decomp_dir)
    from .analysis.struct_map import StructMap

    _global_struct_map = StructMap.load(decomp_dir / "struct_map.json")
    callgraph = load_callgraph(decomp_dir)
    _global_caller_ctx = (
        {"callgraph": callgraph, "decomp_dir": str(decomp_dir)} if callgraph else None
    )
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
