/* Compound guard cases: BOOL_AND / BOOL_OR conditions combining a length check
 * with an unrelated flag test. Pinned to -O0 so the bitwise operator lowers to
 * a single CBRANCH on the boolean op, not two separate branches. */
#include "sink.h"

/* Compound AND guard: the sink runs only when (n <= 64) AND (flag != 0).
 * Written with a BITWISE & on the two boolean results (not &&, which lowers to
 * two separate branches) and forced to -O0 so the compiler folds both compares
 * into a single CBRANCH on a BOOL_AND rather than splitting them. The detector
 * must walk the AND, keep the compare that bounds the length (n <= 64), and
 * ignore the unrelated flag test. Capacity 16, guard permits 64. Exercises
 * condition_compares' AND-on-true path end to end.
 *
 * -O0 is pinned per function via the optimize attribute: at the file's -O1 the
 * bitwise & is lowered to a two-branch short-circuit and the BOOL_AND never
 * forms. (The negate path — BOOL_NEGATE over a compare — is NOT reproducible on
 * this toolchain: Ghidra folds/De-Morgans negation into branch polarity in every
 * source form tried, so that path is pinned at unit level only, in
 * tests/test_guards.py::TestConditionCompares::test_bool_negate_flips_sense.) */
E2E_CASE __attribute__((optimize("O0")))
long pos_compound_and_guard_cap16(unsigned int n, int flag, const char *src)
{
    char *p = malloc(16);
    if ((n <= 64) & (flag != 0))
        memcpy(p, src, n);
    return p[0];
}

/* Phi-based bound: the guard's right-hand side is a phi (conditional offset)
 * plus a constant.  The detector must recover the constant additive component
 * through the phi (partial fold) and prove the guard is insufficient even at
 * the minimum phi value.  Buffer = 64, guard allows up to offset + 128 where
 * offset is 0 or some_field — even at offset = 0, 128 > 64 → wrong bound.
 *
 * Reproduces the mt_wifi.ko RTMPDeFragmentDataFrame false-negative where the
 * solver failed to fold through MULTIEQUAL and mislabelled the sink as
 * "unguarded" instead of "wrong bound".  Pinned to -O0 so the phi survives
 * optimizer lowering. */
E2E_CASE __attribute__((optimize("O0")))
long pos_phi_bound_guard_cap64(unsigned int n, int flag, const char *src)
{
    char *p = malloc(64);
    volatile unsigned int offset;
    if (flag)
        offset = 32;
    else
        offset = 0;
    if (n <= offset + 128)
        memcpy(p, src, n);
    return p[0];
}

/* OR-guarded sink: (n <= 64) OR (flag != 0) with the copy on the true edge.
 * Bitwise | at -O0 forms a single CBRANCH on a BOOL_OR. The solver encodes the
 * OR natively and correctly identifies that n = 64 satisfies the first disjunct
 * (n <= 64) and overflows the 16-byte buffer — a real overflow, even though the
 * OR could also be satisfied by the flag disjunct alone. Capacity 16, guard
 * permits 64. Exercises solver's OR-condition handling end to end. */
E2E_CASE __attribute__((optimize("O0")))
long pos_or_guard_cap16(unsigned int n, int flag, const char *src)
{
    char *p = malloc(16);
    if ((n <= 64) | (flag != 0))
        memcpy(p, src, n);
    return p[0];
}
