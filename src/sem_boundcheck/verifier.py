"""Thin Z3 verdict over data-flow candidates.

Each candidate already carries a guard constant that a data-flow slice proved
bounds the sink's length operand, plus the destination buffer's capacity, the
compare opcode's signedness, and the operand bit width. This stage asks one
bit-vector question:

    does there exist a length L such that the guard passes yet the copy exceeds
    capacity?

- ``passes`` uses signed or unsigned comparison per the opcode (``INT_SLESS`` vs
  ``INT_LESS``) and ``<=`` vs ``<`` per inclusivity.
- ``overflow`` is always an *unsigned* ``L > capacity``: the value reaching a
  ``memcpy``/``memmove`` length is ``size_t``, so a negative length permitted by
  a *signed* guard wraps to a huge copy. Catching that sign/width trap — not
  re-deriving ``gap > 0`` — is this layer's real value. For a plain unsigned
  guard with ``guard > capacity`` the query reduces to the gap being positive.
"""

from z3 import UGT, ULE, ULT, BitVec, BitVecVal, Solver, sat


def verify_overflow(capacity, guard, width_bits=32, signed=False, inclusive=True):
    """Return a sat witness dict, or None if no overflowing length passes."""
    L = BitVec("length", width_bits)
    cap = BitVecVal(capacity, width_bits)
    bound = BitVecVal(guard, width_bits)

    s = Solver()
    if signed:
        s.add(L <= bound if inclusive else L < bound)
    else:
        s.add(ULE(L, bound) if inclusive else ULT(L, bound))
    # Sink interprets the length as unsigned size_t.
    s.add(UGT(L, cap))

    if s.check() != sat:
        return None

    val = s.model()[L].as_long()  # unsigned value of the bit-vector
    overflow = (val - capacity) & ((1 << width_bits) - 1)
    return {
        "status": "sat",
        "model": "single_write",
        "data_size": val,
        "data_size_hex": hex(val),
        "overflow_bytes": overflow,
        "width_bits": width_bits,
        "signed_guard": signed,
    }


def verify_candidate(candidate):
    # These are required, not defaulted: the detector always sets them, and a
    # silent width/sign/inclusivity default would model the wrong comparison
    # (e.g. treating an exclusive ``<`` guard as ``<=`` -> a one-byte false
    # positive). A missing key is a loud bug, not something to paper over.
    capacity = candidate["alloc_size"]
    guard = candidate["guard_const"]
    width = candidate["width_bits"]
    signed = candidate["signed"]
    inclusive = candidate["inclusive"]

    gap = guard - capacity
    result = verify_overflow(capacity, guard, width, signed, inclusive)
    if result:
        result["gap"] = gap
        return result

    return {
        "status": "unsat",
        "gap": gap,
        "detail": "no length both passes the guard and exceeds capacity",
    }


def verify_all(candidates):
    confirmed = []
    unconfirmed = []

    for c in candidates:
        verification = verify_candidate(c)
        entry = {**c, "z3": verification}
        if verification["status"] == "sat":
            confirmed.append(entry)
        else:
            unconfirmed.append(entry)

    return {
        "confirmed": confirmed,
        "unconfirmed": unconfirmed,
        "summary": {
            "total_candidates": len(candidates),
            "confirmed_overflows": len(confirmed),
            "unconfirmed": len(unconfirmed),
        },
    }
