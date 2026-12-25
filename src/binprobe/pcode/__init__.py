"""Sink-anchored data-flow analysis over Ghidra high-pcode JSON.

Consumes the ``*.pcode.json`` sidecars emitted by ``ghidra-decomp --pcode`` and
finds buffer-overflow candidates: a write sink whose length operand is bounded by
a guard constant larger than the destination buffer's capacity.

Subpackages:

- ``ir`` — pcode IR data model and control-flow graph primitives
- ``analysis`` — sinks, allocators, dataflow, capacity, pointers, checkers
- ``solving`` — Z3-based verification and unguarded-copy detection
"""

__all__ = ["detect"]


def __getattr__(name):
    if name == "detect":
        from .detector import detect

        return detect
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
