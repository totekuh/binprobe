"""Checker architecture: pluggable detection strategies.

Each checker is a subclass of :class:`Checker` that receives a :class:`SinkContext`
(the shared per-sink state computed once by the detector loop) and returns a list
of candidate dicts. The detector runs all registered checkers in order; the first
one that returns candidates wins (more specific checkers are listed first).

Adding a new detection strategy = write a Checker subclass, append to ``CHECKERS``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ...confidence import Confidence

if TYPE_CHECKING:
    from ..ir.cfg import Dominators
    from ..ir.model import Func
    from .sinks import Sink


@dataclass
class SinkContext:
    """Shared per-sink state, computed once by the detector loop."""

    func: Func
    sink: Sink
    capacity: int
    cap_source: str
    cap_conf: Confidence
    cap_detail: str
    len_vns: set
    sink_block: int
    width_bytes: int
    branches: list  # [(cbr_block, false_block, true_block, cond_vn), ...]
    dom: Dominators
    sliced: Callable  # the per-function backward-slice cache
    compare_list: list  # all compare ops in the function
    alloc_line: int
    length_multiplier: int  # 1 for simple sinks; >1 for product sinks (fread)
    solver_found_upper_bound: bool = False


class Checker:
    """Base class for detection strategies.

    Subclass and implement :meth:`check`. Each checker receives the same
    ``SinkContext`` and returns a list of candidate dicts (empty = no finding).
    """

    def check(self, ctx: SinkContext) -> list[dict]:
        raise NotImplementedError


def run_checkers(checkers: list[Checker], ctx: SinkContext) -> list[dict]:
    """Run checkers in order; return results from the first one that fires.

    More specific checkers go first (e.g. solver before unguarded). The first
    checker that returns a non-empty list wins — later checkers are skipped for
    this sink to avoid double-reporting.
    """
    for checker in checkers:
        results = checker.check(ctx)
        if results:
            return results
    return []
