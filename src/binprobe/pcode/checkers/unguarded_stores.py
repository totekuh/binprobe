"""Unguarded inlined-copy checker (STORE-based).

Thin wrapper around :func:`solving.unguarded_stores.check_unguarded_stores`.
"""

from ..solving.unguarded_stores import check_unguarded_stores
from . import CheckContext, Checker


class UnguardedStoreChecker(Checker):
    """Inlined memcpy (STORE ops) with no bounds check."""

    name = "unguarded-store"
    scope = "function"

    def check(self, ctx: CheckContext) -> list[dict]:
        return check_unguarded_stores(
            ctx.func,
            ctx.struct_map,
            ctx.global_field_caps,
            caller_ctx=ctx.caller_ctx,
            dom=ctx.dom,
            dispatch_vars=ctx.dispatch_vars,
        )
