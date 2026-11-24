"""Z3-based verification and unguarded-copy detection."""

from .solver import (
    SolverGuardChecker,
    check_guard_overflow,
    compare_ops,
    plausible_guard,
)
from .store_extent import check_store_extent
from .unguarded import UnguardedCopyChecker

__all__ = [
    "SolverGuardChecker",
    "UnguardedCopyChecker",
    "check_guard_overflow",
    "check_store_extent",
    "compare_ops",
    "plausible_guard",
]
