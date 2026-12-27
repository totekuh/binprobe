/* Variable-bound guard cases: the guard's bound operand contains a phi node,
 * memory load, or struct field mixed with a constant.  The detector must
 * recover the constant additive component through partial folding and prove
 * the guard is insufficient even at the minimum variable value.
 *
 * Models the mt_wifi.ko RTMPDeFragmentDataFrame pattern where the solver
 * previously failed to fold through MULTIEQUAL and mislabelled guarded sinks
 * as "no bounds check".  All cases pinned to -O0 so phi nodes survive. */
#include "sink.h"

/* ---- Pattern 1: accumulated-length guard (the RTMPDeFragmentDataFrame shape)
 *
 * Guard checks total accumulated copy length against a variable + constant.
 * len + accumulated <= offset + MAX_FRAME where offset is conditional (phi).
 * Buffer = 64, MAX_FRAME = 128.  Even at offset = 0: 128 > 64 → wrong bound.
 *
 * The length arg to memmove is `n`, but the guard compares `n + accum` against
 * the bound — the shared-varnode link connects the guard to the sink. */
E2E_CASE __attribute__((optimize("O0")))
long pos_accum_phi_guard_cap64(unsigned int n, unsigned int accum,
                               int mode, const char *src)
{
    char *p = malloc(64);
    volatile unsigned int hdr_offset;
    if (mode == 2)
        hdr_offset = 0;
    else
        hdr_offset = *(volatile unsigned char *)src;
    if (n + accum <= hdr_offset + 128)
        memmove(p, src, n);
    return p[0];
}

/* ---- Pattern 2: struct-field load in bound
 *
 * Guard bound is loaded from a struct field + constant.  The LOAD is opaque
 * to exact folding, but the constant addend (256) exceeds capacity (64).
 * Exercises partial fold through LOAD (not phi). */
E2E_CASE __attribute__((optimize("O0")))
long pos_field_load_bound_cap64(unsigned int n, const char *ctx,
                                const char *src)
{
    char *p = malloc(64);
    volatile unsigned int limit = *(volatile unsigned int *)(ctx + 0x10);
    if (n <= limit + 256)
        memcpy(p, src, n);
    return p[0];
}

/* ---- Pattern 3: multi-fragment reassembly (closest to real driver)
 *
 * First fragment: copy header bytes (bounded by byte cast, always safe).
 * Subsequent fragments: copy payload with guard `payload_len + total <= hdr + MAX`.
 * Buffer = 32, MAX = 64.  Even at hdr = 0: 64 > 32 → wrong bound.
 *
 * The first copy (hdr_len bytes) has no explicit guard but the byte cast
 * limits it to 255 — well within the 32-byte buffer for typical header
 * sizes, though the detector may still flag it as unguarded (no dominating
 * branch).  The second copy is the one that must be detected as guard_mismatch
 * through the phi. */
E2E_CASE __attribute__((optimize("O0")))
long pos_reassembly_guard_cap32(unsigned int payload_len,
                                unsigned int total_so_far,
                                int is_first, const char *src)
{
    char *p = malloc(32);
    volatile unsigned int hdr_len;
    if (is_first)
        hdr_len = 0;
    else
        hdr_len = (unsigned char)(*(volatile unsigned char *)src);
    if (payload_len + total_so_far <= hdr_len + 64)
        memmove(p, src, payload_len);
    return p[0];
}

/* ---- Pattern 4: phi within capacity (negative — guard might be sufficient)
 *
 * Guard bound is phi(0, 16) + 32.  Capacity = 64.  Partial fold: 0 + 32 = 32.
 * 32 <= 64 → guard acknowledged, finding suppressed.  NOT a confirmed overflow
 * (the actual bound could be 16 + 32 = 48, still within capacity). */
E2E_CASE __attribute__((optimize("O0")))
long neg_phi_bound_within_cap64(unsigned int n, int flag, const char *src)
{
    char *p = malloc(64);
    volatile unsigned int offset;
    if (flag)
        offset = 16;
    else
        offset = 0;
    if (n <= offset + 32)
        memcpy(p, src, n);
    return p[0];
}

/* ---- Pattern 5: nested phi + add chain
 *
 * Bound = phi(phi(0, field), 10) + 200.  Two phi levels.  Capacity = 64.
 * Partial fold: innermost min = 0, outer min = min(0, 10) = 0.  0 + 200 = 200.
 * 200 > 64 → wrong bound.  Exercises recursive partial folding. */
E2E_CASE __attribute__((optimize("O0")))
long pos_nested_phi_bound_cap64(unsigned int n, int flag1, int flag2,
                                const char *src)
{
    char *p = malloc(64);
    volatile unsigned int inner;
    if (flag1)
        inner = *(volatile unsigned int *)src;
    else
        inner = 0;
    volatile unsigned int outer;
    if (flag2)
        outer = inner;
    else
        outer = 10;
    if (n <= outer + 200)
        memcpy(p, src, n);
    return p[0];
}
