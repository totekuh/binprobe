"""Command injection provenance checker (CWE-78).

Thin wrapper around :func:`solving.cmd_injection.check_cmd_injection`.
"""

from ..solving.cmd_injection import check_cmd_injection
from . import CheckContext, Checker


class CmdInjectionChecker(Checker):
    """Variable argument reaches system/popen/execve."""

    name = "cmd"
    scope = "function"

    def check(self, ctx: CheckContext) -> list[dict]:
        return check_cmd_injection(ctx.func, dom=ctx.dom)
