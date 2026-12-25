"""Loop-copy overflow checker (CWE-120).

Thin wrapper around :func:`solving.loop_sinks.check_loop_sinks`.
"""

from ..solving.loop_sinks import check_loop_sinks
from . import CheckContext, Checker


class LoopSinkChecker(Checker):
    """Unbounded copy loop with no guard on iteration count."""

    name = "loop-sink"
    scope = "function"

    def check(self, ctx: CheckContext) -> list[dict]:
        return check_loop_sinks(
            ctx.func,
            dom=ctx.dom,
            branches=ctx.branches,
            sliced=ctx.sliced,
            struct_map=ctx.struct_map,
            global_field_caps=ctx.global_field_caps,
            caller_ctx=ctx.caller_ctx,
        )
