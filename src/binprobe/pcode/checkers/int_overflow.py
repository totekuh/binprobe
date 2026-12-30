"""Integer overflow in allocation size checker (CWE-190).

Thin wrapper around :func:`solving.int_overflow.check_int_overflow`.
"""

from ..solving.int_overflow import check_int_overflow
from . import CheckContext, Checker


class IntOverflowChecker(Checker):
    """Allocation size wraps due to unchecked multiplication/addition."""

    name = "int-overflow"
    scope = "function"

    def check(self, ctx: CheckContext) -> list[dict]:
        return check_int_overflow(ctx.func, dom=ctx.dom, caller_ctx=ctx.caller_ctx)
