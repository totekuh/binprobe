"""Backward compatibility — checker base moved to pcode.checkers."""

from ..checkers import CheckContext, Checker, run_sink_checkers

SinkContext = CheckContext
run_checkers = run_sink_checkers

__all__ = ["CheckContext", "Checker", "SinkContext", "run_checkers", "run_sink_checkers"]
