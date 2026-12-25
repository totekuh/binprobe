"""Shared e2e test utilities."""

import sys
from enum import Enum

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[no-redef]  # noqa: F401


class CveOutcome(str, Enum):
    PASS = "pass"
    XFAIL = "xfail"


BUG_CLASS_TO_MODEL = {
    "guard_mismatch": "single_write",
    "unguarded_copy": "unguarded_copy",
    "cmd_injection": "cmd_injection",
    "int_overflow": "int_overflow",
    "loop_copy": "loop_copy",
}
