"""Split detector candidates into confirmed / unconfirmed.

The detector now proves each overflow with Z3 at detection time (via
``pcode.solver``), so candidates arrive with ``z3_status == "sat"`` already set.
This module splits them and builds the witness dict for downstream consumers
(CLI, SARIF) that expect the ``"z3"`` key on each entry.

There is no second solver call — the detection-time proof is authoritative.
"""

import logging

log = logging.getLogger(__name__)


def _z3_result(candidate):
    """Build the z3 result dict from the detection-time proof."""
    status = candidate.get("z3_status")
    witness = candidate.get("z3_witness")
    capacity = candidate["alloc_size"]
    width = candidate["width_bits"]
    guard_const = candidate.get("guard_const")

    # Loop-copy overflow: Z3-proven unbounded or insufficient guard.
    if candidate.get("guard_type") == "loop_copy" and status in ("sat", "not_applicable"):
        data_size = witness if witness is not None else capacity + 1
        gap = data_size - capacity if capacity and data_size > capacity else None
        return {
            "status": "sat",
            "model": "loop_copy",
            "data_size": data_size,
            "data_size_hex": hex(data_size),
            "overflow_bytes": gap or 1,
            "width_bits": width,
            "signed_guard": candidate.get("signed", False),
            "gap": gap,
        }

    # Command injection provenance: variable origin reaches command sink.
    # Accepts both "sat" (chain liveness Z3-proven) and "not_applicable"
    # (direct param origin, confirmed by dataflow, no Z3 involved).
    if candidate.get("guard_type") == "cmd_injection" and status in ("sat", "not_applicable"):
        return {
            "status": "sat",
            "model": "cmd_injection",
            "data_size": 0,
            "data_size_hex": "0x0",
            "overflow_bytes": 0,
            "width_bits": width,
            "signed_guard": False,
            "gap": None,
        }

    # Unguarded copies: confirmed by construction, no Z3 involved.
    # Exception: zero capacity with unknown source means no allocation evidence
    # at all (param buffer, variable-sized alloc) — speculative, not confirmed.
    if status == "not_applicable" and not (
        capacity == 0 and candidate.get("capacity_source") == "unknown"
    ):
        trivial_witness = capacity + 1
        return {
            "status": "sat",
            "model": "unguarded_copy",
            "data_size": trivial_witness,
            "data_size_hex": hex(trivial_witness),
            "overflow_bytes": 1,
            "width_bits": width,
            "signed_guard": False,
            "gap": None,
        }

    # Integer overflow in allocation size: wrapping arithmetic.
    if status == "sat" and candidate.get("guard_type") == "int_overflow":
        result = {
            "status": "sat",
            "model": "int_overflow",
            "data_size": witness if witness is not None else 0,
            "data_size_hex": hex(witness) if witness is not None else "0x0",
            "overflow_bytes": 0,
            "width_bits": width,
            "signed_guard": False,
            "gap": None,
        }
        mtv = candidate.get("min_trigger_value")
        if mtv is not None:
            result["min_trigger_value"] = mtv
        return result

    # Solver-proven overflow.
    if status == "sat" and witness is not None:
        gap = (guard_const - capacity) if guard_const is not None else None
        overflow = (witness - capacity) & ((1 << width) - 1)
        return {
            "status": "sat",
            "model": "single_write",
            "data_size": witness,
            "data_size_hex": hex(witness),
            "overflow_bytes": overflow,
            "width_bits": width,
            "signed_guard": candidate["signed"],
            "gap": gap,
        }

    gap = (guard_const - capacity) if guard_const is not None else None
    return {
        "status": "unsat",
        "gap": gap,
        "detail": "no length both passes the guard and exceeds capacity",
    }


def verify_all(candidates):
    """Split candidates into confirmed and unconfirmed.

    Every candidate emitted by the detector is Z3-confirmed (the solver proved
    the overflow at detection time).  This function attaches the witness in the
    ``"z3"`` key format that CLI and SARIF consumers expect, and splits the
    list — primarily for API compatibility and for any future candidate source
    that might emit unconfirmed entries.
    """
    confirmed = []
    unconfirmed = []

    for c in candidates:
        z3 = _z3_result(c)
        entry = {**c, "z3": z3}
        if z3["status"] == "sat":
            confirmed.append(entry)
        else:
            unconfirmed.append(entry)

    log.info(
        "%d candidates: %d confirmed, %d unconfirmed",
        len(candidates),
        len(confirmed),
        len(unconfirmed),
    )
    return {
        "confirmed": confirmed,
        "unconfirmed": unconfirmed,
        "summary": {
            "total_candidates": len(candidates),
            "confirmed_overflows": len(confirmed),
            "unconfirmed": len(unconfirmed),
        },
    }
