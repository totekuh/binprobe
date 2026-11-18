"""
Z3 verification of allocation/guard mismatch candidates.

Generic model: given an allocation of size A and a bounds check allowing up to G,
prove there exists input_size where A < input_size <= G (overflow that passes check).

Also models multi-write scenarios (fragmented input, chunked copies) where
individual writes pass per-write checks but total exceeds allocation.
"""

from z3 import BitVec, BitVecVal, Solver, Sum, sat


def verify_single_write(alloc, guard):
    data_size = BitVec("data_size", 32)
    s = Solver()
    s.add(data_size > 0)
    s.add(data_size > BitVecVal(alloc, 32))
    s.add(data_size <= BitVecVal(guard, 32))

    if s.check() == sat:
        m = s.model()
        val = m[data_size].as_long()
        return {
            "status": "sat",
            "model": "single_write",
            "data_size": val,
            "data_size_hex": hex(val),
            "overflow_bytes": val - alloc,
        }
    return None


def verify_multi_write(alloc, guard, max_writes=8):
    for n in range(2, max_writes + 1):
        sizes = [BitVec(f"write_{i}", 32) for i in range(n)]
        s = Solver()

        for sz in sizes:
            s.add(sz > 0)
            s.add(sz <= BitVecVal(guard, 32))

        total = Sum(sizes)
        s.add(total > BitVecVal(alloc, 32))
        s.add(total <= BitVecVal(guard, 32))

        if s.check() == sat:
            m = s.model()
            write_sizes = [m[sz].as_long() for sz in sizes]
            total_val = sum(write_sizes)
            return {
                "status": "sat",
                "model": "multi_write",
                "n_writes": n,
                "write_sizes": write_sizes,
                "total": total_val,
                "total_hex": hex(total_val),
                "overflow_bytes": total_val - alloc,
            }

    return None


def verify_candidate(candidate):
    alloc = candidate["alloc_size"]
    guard = candidate["guard_const"]

    if guard <= alloc:
        return {"status": "no_gap", "detail": "guard <= alloc, no mismatch"}

    gap = guard - alloc

    result = verify_single_write(alloc, guard)
    if result:
        result["gap"] = gap
        return result

    result = verify_multi_write(alloc, guard)
    if result:
        result["gap"] = gap
        return result

    return {"status": "unsat", "gap": gap, "detail": "gap exists but no satisfying model found"}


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
