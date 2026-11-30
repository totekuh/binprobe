"""Sink-anchored overflow detection over high-pcode.

For each function:

1. find write sinks (:mod:`sinks`) and recover buffer capacity (:mod:`allocs`);
2. backward-slice each sink's length operand;
3. run each registered checker (:mod:`checkers`) against the sink — the first one
   that fires wins (more specific checkers go first);
4. collect and deduplicate candidates.

Checkers are pluggable subclasses of :class:`checkers.Checker` registered in
``SINK_CHECKERS`` (per-sink, first-wins) and ``FUNCTION_CHECKERS`` (per-function).
Adding a new detection strategy = write a Checker subclass in ``pcode/checkers/``.

Nothing here is target-specific: sinks and allocators are matched by generic
libc/kernel names and the ``alloc`` substring, never by any one driver's symbols.
"""

import logging
from dataclasses import replace
from pathlib import Path

from ..confidence import Confidence
from .analysis.alloc_map import load_field_caps
from .analysis.allocs import find_allocations
from .analysis.call_chain import enrich_candidates, load_function_names
from .analysis.callers import load_callgraph
from .analysis.capacity import recover_capacity
from .analysis.dataflow import SliceTooLarge, backward_slice
from .analysis.finding_tier import enrich_confidence, enrich_tiers
from .analysis.jni import annotate_jni_candidates, is_jni_binary, propagate_jni_boundary
from .analysis.noreturn import noreturn_blocks
from .analysis.sinks import find_sinks
from .checkers import (
    CheckContext,
    function_checkers,
    run_sink_checkers,
    sink_checkers,
)
from .ir.cfg import Dominators
from .ir.model import Func, input_vn
from .solving.path_verify import verify_path
from .solving.solver import compare_ops

log = logging.getLogger(__name__)


def _addr_int(hexstr):
    try:
        return int(hexstr, 16)
    except (TypeError, ValueError):
        return 0


def _collect_branches(func):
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
    return branches


def detect_in_func(
    func,
    sinks=None,
    global_field_caps=None,
    caller_ctx=None,
    struct_map=None,
    enabled_checkers=None,
):
    """Return overflow candidates (candidate dicts) for one function."""
    if sinks is None:
        sinks = find_sinks(func)

    allocs = find_allocations(func) if sinks else []
    alloc_line = _addr_int(func.op(allocs[0]["seq"]).get("addr")) if allocs else 0
    dead = noreturn_blocks(func)
    dom = Dominators(func, dead_preds=dead or None)
    cmp_list = compare_ops(func)

    slice_cache: dict = {}
    _MISSING = object()

    def sliced(start):
        key = start if isinstance(start, str) else tuple(start)
        cached = slice_cache.get(key, _MISSING)
        if cached is _MISSING:
            try:
                cached, _ = backward_slice(func, start)
            except SliceTooLarge:
                cached = None
            slice_cache[key] = cached
        return cached

    branches = _collect_branches(func)

    base_ctx = CheckContext(
        func=func,
        branches=branches,
        dom=dom,
        sliced=sliced,
        compare_list=cmp_list,
        struct_map=struct_map,
        global_field_caps=global_field_caps,
        caller_ctx=caller_ctx,
    )

    out = []

    # Function-level checkers (run once per function, no capacity needed)
    for checker in function_checkers():
        if enabled_checkers and checker.name not in enabled_checkers:
            continue
        cands = checker.check(base_ctx)
        for c in cands:
            c.setdefault("path_verified", True)
        out.extend(cands)

    # Per-sink checkers (need capacity recovery)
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
        if len_vns is None:
            continue  # slice too large — can't analyse this sink
        sink_block = func.block_of_seq.get(sink.seq)
        if sink_block is None:
            continue

        width_bytes = sink.length_size or func.varnode_size(sink.length_vn)
        if not width_bytes:
            continue

        ctx = replace(
            base_ctx,
            sink=sink,
            capacity=capacity,
            cap_source=cap_source,
            cap_conf=cap_conf,
            cap_detail=cap_detail,
            len_vns=len_vns,
            sink_block=sink_block,
            width_bytes=width_bytes,
            alloc_line=alloc_line,
            length_multiplier=sink.length_multiplier,
            solver_found_upper_bound=False,
        )

        active = [c for c in sink_checkers() if not enabled_checkers or c.name in enabled_checkers]
        candidates = run_sink_checkers(active, ctx)
        estimated = cap_conf is not None and cap_conf != Confidence.high
        for cand in candidates:
            pv = verify_path(func, sink, capacity, width_bytes * 8)
            if pv is False:
                log.debug("path verify UNSAT, dropping %s/%s", func.name, sink.callee)
                continue
            cand["path_verified"] = pv is True
            cand["allocation_estimated"] = estimated
            cand.setdefault("sink_type", "copy_call")
            out.append(cand)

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
        return (conf, 0 if gap is None else 1, -(gap or 0))

    out.sort(key=sort_key)
    return out


_global_field_caps = None
_global_caller_ctx = None
_global_struct_map = None
_global_enabled_checkers = None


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
            enabled_checkers=_global_enabled_checkers,
        )
    except (ValueError, KeyError, OSError, SliceTooLarge) as e:
        log.debug("failed to analyse %s: %s: %s", pf, type(e).__name__, e)
        return (False, 0, [], f"{pf}: {type(e).__name__}: {e}")
    except Exception as e:
        log.warning("unexpected error analysing %s: %s: %s", pf, type(e).__name__, e)
        return (False, 0, [], f"{pf}: {type(e).__name__}: {e}")
    log.debug("%s: %d sinks, %d candidates", pf, len(sinks), len(cands))
    return (True, len(sinks), cands, None)


def detect(decomp_dir, jobs=1, enabled_checkers=None):
    """Scan every ``*.pcode.json`` under ``decomp_dir``.

    Returns ``(candidates, n_funcs, n_sinks, failures)``.
    """
    global _global_field_caps, _global_caller_ctx, _global_struct_map  # noqa: PLW0603
    global _global_enabled_checkers  # noqa: PLW0603

    decomp_dir = Path(decomp_dir)
    _global_field_caps = load_field_caps(decomp_dir)
    from .analysis.struct_map import StructMap

    _global_struct_map = StructMap.load(decomp_dir / "struct_map.json")
    _global_enabled_checkers = enabled_checkers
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

    candidates = _dedup_sort(candidates)
    names_map = load_function_names(str(decomp_dir))
    enrich_candidates(candidates, callgraph, str(decomp_dir), names=names_map)
    func_names = list(names_map.values())
    jni_binary = is_jni_binary(func_names)
    annotate_jni_candidates(candidates, jni_binary)
    propagate_jni_boundary(candidates)
    enrich_tiers(candidates)
    enrich_confidence(candidates)
    return candidates, n_funcs, n_sinks, failures
