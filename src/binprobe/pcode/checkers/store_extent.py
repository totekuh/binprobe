"""Store-extent overflow checker (CWE-787).

Thin wrapper around :func:`solving.store_extent.check_store_extent`.
"""

from ..solving.store_extent import check_store_extent
from . import CheckContext, Checker


class StoreExtentChecker(Checker):
    """Constant-sized writes through a parameter exceed the guard guarantee."""

    name = "store-extent"
    scope = "function"

    def check(self, ctx: CheckContext) -> list[dict]:
        return check_store_extent(ctx.func, dom=ctx.dom, struct_map=ctx.struct_map)
