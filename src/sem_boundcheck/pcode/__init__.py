"""Sink-anchored data-flow analysis over Ghidra high-pcode JSON.

Consumes the ``*.pcode.json`` sidecars emitted by ``ghidra-decomp --pcode`` and
finds buffer-overflow candidates: a write sink whose length operand is bounded by
a guard constant larger than the destination buffer's capacity.
"""

__all__ = ["detect"]


def __getattr__(name):
    # Lazy so importing submodules (model, cfg, dataflow) does not require the
    # whole package to import cleanly.
    if name == "detect":
        from .detector import detect

        return detect
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
