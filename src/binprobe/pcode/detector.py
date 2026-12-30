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
from typing import NamedTuple

from ..confidence import Confidence
from .analysis.alloc_map import load_field_caps
from .analysis.allocs import find_allocations
from .analysis.call_chain import (
    _norm_addr,
    enrich_candidates,
    load_function_names,
    read_callgraph_json,
)
from .analysis.callers import load_callgraph
from .analysis.capacity import recover_capacity
from .analysis.cmd_enrich import enrich_cmd_templates
from .analysis.dataflow import SliceTooLarge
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
from .ir.model import Func
from .resolvers import make_resolve_callee, make_resolve_param
from .solving.caller_constraints import caller_suppresses_overflow, width_suppresses_overflow
from .solving.helpers import addr_int, build_branches, dispatch_variables, make_slice_cache
from .solving.path_verify import verify_path
from .solving.solver import compare_ops

log = logging.getLogger(__name__)


def detect_in_func(
    func,
    sinks=None,
    global_field_caps=None,
    caller_ctx=None,
    struct_map=None,
    enabled_checkers=None,
    resolve_callee=None,
):
    """Return overflow candidates (candidate dicts) for one function."""
    if sinks is None:
        sinks = find_sinks(func)

    allocs = find_allocations(func) if sinks else []
    alloc_line = addr_int(func.op(allocs[0]["seq"]).get("addr")) if allocs else 0
    dead = noreturn_blocks(func)
    dom = Dominators(func, dead_preds=dead or None)
    cmp_list = compare_ops(func)

    sliced = make_slice_cache(func, resolve_callee=resolve_callee)
    branches = build_branches(func)
    dv = dispatch_variables(func, cmp_list)
    resolve_param = make_resolve_param(func, caller_ctx)

    base_ctx = CheckContext(
        func=func,
        branches=branches,
        dom=dom,
        sliced=sliced,
        compare_list=cmp_list,
        struct_map=struct_map,
        global_field_caps=global_field_caps,
        caller_ctx=caller_ctx,
        resolve_callee=resolve_callee,
        resolve_param=resolve_param,
        dispatch_vars=dv,
    )

    out = []

    # Function-level checkers (run once per function, no capacity needed)
    for checker in function_checkers():
        if enabled_checkers and checker.name not in enabled_checkers:
            continue
        cands = [c.to_dict() if hasattr(c, "to_dict") else c for c in checker.check(base_ctx)]
        for c in cands:
            if caller_suppresses_overflow(func, c, caller_ctx):
                log.debug("caller constraint suppressed %s/%s", func.name, c.get("sink", "?"))
                continue
            c.setdefault("path_verified", True)
            c.setdefault("checker", checker.name)
            out.append(c)

    # Per-sink checkers. Capacity recovery runs first; guard-mismatch needs it,
    # but the unguarded checker fires on the absence of a guard regardless of
    # buffer size, so it runs even when capacity is unknown.
    for sink in sinks:
        capacity, cap_source, cap_conf, cap_detail = recover_capacity(
            func,
            sink,
            allocs=allocs,
            global_field_caps=global_field_caps,
            caller_ctx=caller_ctx,
        )

        len_vns = sliced(sink.length_vn)
        if len_vns is None:
            # Slice exceeded the cap (SliceTooLarge). Can't analyse this sink,
            # but log it so the skip stays traceable (never silently dropped).
            log.debug(
                "slice too large, skipping sink %s@%s in %s",
                sink.callee,
                sink.op.get("addr", "?"),
                func.name,
            )
            continue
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

        all_sink = [
            c for c in sink_checkers() if not enabled_checkers or c.name in enabled_checkers
        ]
        # Guard-mismatch needs capacity; unguarded does not.
        if capacity is None:
            active = [c for c in all_sink if c.name != "guard-mismatch"]
        else:
            active = all_sink
        if not active:
            continue
        raw, checker_name = run_sink_checkers(active, ctx)
        candidates = [c.to_dict() if hasattr(c, "to_dict") else c for c in raw]
        estimated = cap_conf is not None and cap_conf != Confidence.high
        for cand in candidates:
            if width_suppresses_overflow(func, cand, sink):
                log.debug("width constraint suppressed %s/%s", func.name, sink.callee)
                continue
            if caller_suppresses_overflow(func, cand, caller_ctx, sink):
                log.debug("caller constraint suppressed %s/%s", func.name, sink.callee)
                continue
            pv = verify_path(func, sink, capacity or 0, width_bytes * 8, dom=dom)
            if pv is False:
                log.debug("path verify UNSAT, dropping %s/%s", func.name, sink.callee)
                continue
            cand["path_verified"] = pv is True
            cand["allocation_estimated"] = estimated
            cand.setdefault("sink_type", "copy_call")
            cand.setdefault("checker", checker_name)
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
            c.get("sink_addr", 0),
        )
        if key not in seen:
            seen[key] = c
        else:
            existing = seen[key]
            new_rank = Confidence.rank(c.get("capacity_confidence", ""))
            old_rank = Confidence.rank(existing.get("capacity_confidence", ""))
            if new_rank > old_rank:
                seen[key] = c
                log.debug("dedup: upgrade %s/%s", c["function"], c.get("sink", "?"))
            else:
                log.debug("dedup: drop %s/%s", c["function"], c.get("sink", "?"))
    out = list(seen.values())

    def sort_key(c):
        conf = -Confidence.rank(c.get("capacity_confidence", ""))
        gap = c.get("gap")
        # Primary ordering: confidence, then presence of a gap, then gap size.
        # The remaining keys are stable tie-breakers that make this a TOTAL
        # order, so the result is identical regardless of the order candidates
        # were produced in (serial vs parallel, any jobs=N, any shuffle).
        return (
            conf,
            0 if gap is None else 1,
            -(gap or 0),
            c.get("function", ""),
            c.get("func_addr_hex", ""),
            c.get("sink_addr", 0),
            str(c.get("sink", "")),
            str(c.get("checker", "")),
            str(c.get("guard_type", "")),
        )

    out.sort(key=sort_key)
    return out


class _WorkerState(NamedTuple):
    field_caps: dict | None
    caller_ctx: dict | None
    struct_map: object | None
    enabled_checkers: set | None


_global_field_caps = None
_global_caller_ctx = None
_global_struct_map = None
_global_enabled_checkers = None


def _init_worker(state: _WorkerState) -> None:
    """Set module globals in a fresh worker process."""
    global _global_field_caps, _global_caller_ctx  # noqa: PLW0603
    global _global_struct_map, _global_enabled_checkers  # noqa: PLW0603
    _global_field_caps = state.field_caps
    _global_caller_ctx = state.caller_ctx
    _global_struct_map = state.struct_map
    _global_enabled_checkers = state.enabled_checkers


def _detect_file(pf):
    """Analyse one ``*.pcode.json``. Module-level so it pickles to workers."""
    try:
        func = Func.load(pf)
        sinks = find_sinks(func)
        if not sinks and _global_enabled_checkers is not None:
            func_names = {c.name for c in function_checkers()}
            if not (_global_enabled_checkers & func_names):
                return (True, 0, [], None)
        ctx = None
        if _global_caller_ctx is not None:
            ctx = {**_global_caller_ctx, "func_addr": func.entry}
        resolve = None
        if _global_caller_ctx and _global_caller_ctx.get("decomp_dir"):
            resolve = make_resolve_callee(_global_caller_ctx["decomp_dir"])
        cands = detect_in_func(
            func,
            sinks=sinks,
            global_field_caps=_global_field_caps,
            caller_ctx=ctx,
            struct_map=_global_struct_map,
            enabled_checkers=_global_enabled_checkers,
            resolve_callee=resolve,
        )
    except (ValueError, KeyError, OSError, SliceTooLarge) as e:
        log.debug("failed to analyse %s: %s: %s", pf, type(e).__name__, e)
        return (False, 0, [], f"{pf}: {type(e).__name__}: {e}")
    except Exception as e:
        log.warning(
            "unexpected error analysing %s: %s: %s", pf, type(e).__name__, e, exc_info=True
        )
        return (False, 0, [], f"{pf}: {type(e).__name__}: {e}")
    log.debug("%s: %d sinks, %d candidates", pf, len(sinks), len(cands))
    return (True, len(sinks), cands, None)


def detect(decomp_dir, jobs=1, enabled_checkers=None, function_filter=None, entry_points=None):
    """Scan ``*.pcode.json`` under ``decomp_dir``.

    When *function_filter* is given, only pcode files whose name ends with
    ``_<function_filter>.pcode.json`` are analysed.  Raises ``SystemExit``
    if the function is not found.

    When *entry_points* is a list of function names, only candidates in
    functions reachable (forward callgraph walk) from those entries are
    returned.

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
    raw_callgraph = read_callgraph_json(decomp_dir)
    pcode_files = sorted(decomp_dir.rglob("*.pcode.json"))
    if function_filter:
        suffix = f"_{function_filter}.pcode.json"
        pcode_files = [f for f in pcode_files if f.name.endswith(suffix)]
        if not pcode_files:
            raise SystemExit(f"function '{function_filter}' not found in {decomp_dir}")

    candidates = []
    n_funcs = 0
    n_sinks = 0
    failures = []

    if jobs == 1:
        results = (_detect_file(pf) for pf in pcode_files)
    else:
        import multiprocessing
        from concurrent.futures import ProcessPoolExecutor

        state = _WorkerState(
            field_caps=_global_field_caps,
            caller_ctx=_global_caller_ctx,
            struct_map=_global_struct_map,
            enabled_checkers=_global_enabled_checkers,
        )
        mp_ctx = multiprocessing.get_context("spawn")
        with ProcessPoolExecutor(
            max_workers=jobs or None,
            mp_context=mp_ctx,
            initializer=_init_worker,
            initargs=(state,),
        ) as pool:
            results = list(pool.map(_detect_file, pcode_files, chunksize=4))

    for ok, file_sinks, file_cands, error in results:
        if not ok:
            failures.append(error)
            continue
        n_funcs += 1
        n_sinks += file_sinks
        candidates.extend(file_cands)

    candidates = _dedup_sort(candidates)
    pre_filter = len(candidates)
    candidates = [c for c in candidates if c.get("sink_type") != "store_group"]
    if pre_filter != len(candidates):
        log.info("dropped %d store_group candidates", pre_filter - len(candidates))
    names_map = load_function_names(str(decomp_dir))
    enrich_candidates(candidates, callgraph, str(decomp_dir), names=names_map)
    enrich_cmd_templates(candidates, raw_callgraph, str(decomp_dir))
    func_names = list(names_map.values())
    jni_binary = is_jni_binary(func_names)
    annotate_jni_candidates(candidates, jni_binary)
    propagate_jni_boundary(candidates, callgraph, names_map)
    enrich_tiers(candidates)
    enrich_confidence(candidates)
    if entry_points:
        from .analysis.reachability import reachable_functions

        reachable = reachable_functions(str(decomp_dir), entry_points)
        if reachable is not None:
            before = len(candidates)
            candidates = [
                c for c in candidates if _norm_addr(c.get("func_addr_hex", "")) in reachable
            ]
            log.info("entry-point filter: %d → %d candidates", before, len(candidates))
    return candidates, n_funcs, n_sinks, failures
