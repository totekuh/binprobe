"""Analysis passes: sinks, allocators, dataflow, capacity, pointers, checkers."""

from .allocs import find_allocations
from .capacity import allocation_fields, recover_capacity
from .checkers import Checker, SinkContext, run_checkers
from .dataflow import SliceTooLarge, backward_slice, shared_varnodes
from .pointers import dest_fields, resolve_pointer
from .sinks import Sink, find_sinks

__all__ = [
    "Checker",
    "Sink",
    "SinkContext",
    "SliceTooLarge",
    "allocation_fields",
    "backward_slice",
    "dest_fields",
    "find_allocations",
    "find_sinks",
    "recover_capacity",
    "resolve_pointer",
    "run_checkers",
    "shared_varnodes",
]
