"""IR data model and control-flow graph primitives."""

from .cfg import Dominators, compute_dominators
from .model import Func, input_const, input_vn, op_output_vn

__all__ = [
    "Dominators",
    "Func",
    "compute_dominators",
    "input_const",
    "input_vn",
    "op_output_vn",
]
