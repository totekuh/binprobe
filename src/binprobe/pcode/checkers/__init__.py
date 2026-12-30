"""Checker architecture: pluggable detection strategies.

Each checker is a :class:`Checker` subclass with a ``name`` (CLI-facing) and
``scope`` (``"sink"`` or ``"function"``).  Sink-scope checkers receive a
:class:`CheckContext` enriched with per-sink fields; function-scope checkers
receive the base context with ``sink=None``.

The detector runs sink-scope checkers per sink (first non-empty wins) and
function-scope checkers once per function.  ``--checker`` CLI flag filters by
``name``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ...confidence import Confidence

if TYPE_CHECKING:
    from ..ir.cfg import Dominators
    from ..ir.model import Func


@dataclass
class CheckContext:
    """Shared state for all checkers."""

    func: Func
    # Function-level (always set)
    branches: list = field(default_factory=list)
    dom: Dominators | None = None
    sliced: Callable | None = None
    compare_list: list = field(default_factory=list)
    struct_map: object = None
    global_field_caps: dict | None = None
    caller_ctx: dict | None = None
    resolve_callee: Callable | None = None
    resolve_param: Callable | None = None
    dispatch_vars: frozenset = field(default_factory=frozenset)
    # Sink-level (None for function-level checkers)
    sink: object = None
    capacity: int | None = None
    cap_source: str | None = None
    cap_conf: Confidence | None = None
    cap_detail: str | None = None
    len_vns: set | None = None
    sink_block: int | None = None
    width_bytes: int | None = None
    alloc_line: int = 0
    length_multiplier: int = 1
    solver_found_upper_bound: bool = False

    def require_sink_fields(
        self,
    ) -> tuple[Dominators, Callable, int, set, int]:
        """Validate and return narrowed sink-level fields, or raise."""
        if (
            self.dom is None
            or self.sliced is None
            or self.capacity is None
            or self.len_vns is None
            or self.width_bytes is None
        ):
            raise ValueError(f"{self.func.name}: sink checker missing required context")
        return self.dom, self.sliced, self.capacity, self.len_vns, self.width_bytes

    def require_sink_fields_no_cap(
        self,
    ) -> tuple[Dominators, Callable, set, int]:
        """Like :meth:`require_sink_fields` but capacity may be None."""
        if (
            self.dom is None
            or self.sliced is None
            or self.len_vns is None
            or self.width_bytes is None
        ):
            raise ValueError(f"{self.func.name}: sink checker missing required context")
        return self.dom, self.sliced, self.len_vns, self.width_bytes


class Checker:
    """Base class for detection strategies."""

    name: str = ""
    scope: str = "function"

    def check(self, ctx: CheckContext) -> list:
        raise NotImplementedError


def run_sink_checkers(checkers: list[Checker], ctx: CheckContext) -> tuple[list, str | None]:
    """Run sink-scope checkers in order; first non-empty wins.

    Returns ``(results, checker_name)`` so the caller can tag findings.
    """
    for checker in checkers:
        results = checker.check(ctx)
        if results:
            return results, checker.name
    return [], None


# Lazy imports to avoid circular deps — populated at first access.
_SINK_CHECKERS: list[Checker] | None = None
_FUNCTION_CHECKERS: list[Checker] | None = None


def _init_checkers():
    global _SINK_CHECKERS, _FUNCTION_CHECKERS  # noqa: PLW0603
    if _SINK_CHECKERS is not None:
        return
    from .cmd_injection import CmdInjectionChecker
    from .guard_capacity_mismatch import GuardCapacityMismatchChecker
    from .int_overflow import IntOverflowChecker
    from .loop_sinks import LoopSinkChecker
    from .unguarded import UnguardedCopyChecker
    from .unguarded_stores import UnguardedStoreChecker

    _SINK_CHECKERS = [GuardCapacityMismatchChecker(), UnguardedCopyChecker()]
    _FUNCTION_CHECKERS = [
        UnguardedStoreChecker(),
        CmdInjectionChecker(),
        IntOverflowChecker(),
        LoopSinkChecker(),
    ]


def sink_checkers() -> list[Checker]:
    _init_checkers()
    return _SINK_CHECKERS  # type: ignore[return-value]


def function_checkers() -> list[Checker]:
    _init_checkers()
    return _FUNCTION_CHECKERS  # type: ignore[return-value]


def all_checkers() -> list[Checker]:
    return sink_checkers() + function_checkers()


def checker_names() -> dict[str, Checker]:
    return {c.name: c for c in all_checkers()}
