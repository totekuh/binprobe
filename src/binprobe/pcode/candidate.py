"""Candidate dataclass — single source of truth for finding fields."""

from __future__ import annotations

from dataclasses import dataclass, field, fields


@dataclass(slots=True)
class Candidate:
    """A detected vulnerability candidate.

    Every field that can appear on a finding must be declared here.
    Undeclared setattr raises AttributeError (slots enforced).

    None == absent contract
    -----------------------
    The dict-like accessors treat a field set to ``None`` as *not present*:
    ``"x" in cand`` is False when ``cand.x is None``, ``get("x")`` returns the
    default, and ``setdefault("x", d)`` overwrites a ``None`` with ``d``. So a
    declared-but-None field is indistinguishable from an unset one through the
    mapping API. Checkers that gate on ``if "x" in cand`` rely on this: to mark
    a flag absent, leave it ``None``; a real ``False``/``0`` reads as present.
    ``_ALWAYS_INCLUDE`` (serialization) is the one place that keeps ``None``
    values, so ``to_dict`` still emits the core fields explicitly.
    """

    function: str = ""
    file: str = ""
    func_addr_hex: str = "0x0"
    alloc_size: int = 0
    alloc_hex: str = "0x0"
    guard_const: int | None = None
    guard_hex: str | None = None
    gap: int | None = None
    alloc_line: int = 0
    guard_line: int | None = None
    alloc_call: str = ""
    guard_check: str = ""
    sink: str = ""
    sink_addr: int = 0
    cmp_op: str | None = None
    signed: bool = False
    inclusive: bool = False
    width_bits: int = 64
    capacity_source: str = "unknown"
    capacity_confidence: str = "low"
    detection_confidence: str = "high"
    guard_type: str | None = None
    sink_type: str | None = None
    z3_status: str = "not_applicable"
    z3_witness: int | None = None
    path_verified: bool = True

    cmd_origins: list | None = None
    cmd_templates: list | None = None
    cmd_caller_templates: list | None = None
    max_extent: int | None = None
    taint_capacity: int | None = None
    alloc_bounded: bool | None = None
    lut_pattern: bool | None = None
    unsigned_wrap_artifact: bool | None = None
    capacity_suspect_ratio: bool | None = None
    min_trigger_value: int | None = None
    arith_kind: str | None = None
    const_factor: int | None = None
    wrapped_size: int | None = None
    loop_block: int | None = None
    loop_store_size: int | None = None

    finding_tier: str | None = None
    confidence: str | None = None
    call_chain: list | None = field(default=None)
    allocation_estimated: bool | None = None
    capacity_detail: str | None = None
    jni_binary: bool | None = None
    jni_boundary: bool | None = None
    param_guarded: bool | None = None

    checker: str | None = None
    z3: dict | None = None

    @classmethod
    def from_dict(cls, d: dict) -> Candidate:
        valid = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in valid})

    @classmethod
    def from_func(cls, func, sink_addr=0, **overrides) -> Candidate:
        from .solving.helpers import addr_int

        defaults = {
            "function": func.name,
            "file": func.path,
            "func_addr_hex": hex(addr_int(func.entry)),
            "sink_addr": sink_addr,
            "alloc_line": sink_addr,
        }
        defaults.update(overrides)
        return cls(**defaults)

    def __getitem__(self, key):
        return getattr(self, key)

    def __setitem__(self, key, value):
        setattr(self, key, value)

    def __contains__(self, key):
        return hasattr(self, key) and getattr(self, key) is not None

    def get(self, key, default=None):
        v = getattr(self, key, default)
        return v if v is not None else default

    def keys(self):
        return self.to_dict().keys()

    def setdefault(self, key, default):
        v = getattr(self, key, None)
        if v is None:
            setattr(self, key, default)
            return default
        return v

    def to_dict(self) -> dict:
        d = {}
        for f in fields(self):
            v = getattr(self, f.name)
            if v is not None or f.name in _ALWAYS_INCLUDE:
                d[f.name] = v
        return d

    @classmethod
    def all_field_names(cls) -> frozenset[str]:
        return frozenset(f.name for f in fields(cls))


_ALWAYS_INCLUDE = frozenset(
    {
        "function",
        "file",
        "func_addr_hex",
        "alloc_size",
        "alloc_hex",
        "alloc_line",
        "alloc_call",
        "guard_const",
        "guard_hex",
        "guard_line",
        "guard_check",
        "guard_type",
        "gap",
        "sink",
        "sink_addr",
        "sink_type",
        "cmp_op",
        "signed",
        "inclusive",
        "width_bits",
        "capacity_source",
        "capacity_confidence",
        "detection_confidence",
        "z3_status",
        "z3_witness",
        "path_verified",
    }
)
