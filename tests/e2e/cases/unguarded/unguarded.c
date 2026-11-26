/* Unguarded copy cases: the copy length has no dominating upper-bound branch,
 * or the dominating branch guards something other than the length. */
#include "sink.h"

/* No guard: the copy length is completely unconstrained. No dominating branch
 * mentions n, so the UnguardedCopyChecker fires. This is the "missing bounds
 * check" bug class (CVE-2026-20465 style). Capacity 64. */
E2E_CASE long pos_unguarded_copy_cap64(unsigned int n, const char *src)
{
    char *p = malloc(64);
    memmove(p, src, n);
    return p[0];
}

/* Unguarded copy with kmalloc + memcpy (not malloc/memmove): tests that the
 * unguarded checker fires regardless of which allocator/sink pair. Cap 32. */
E2E_CASE long pos_unguarded_memcpy_cap32(unsigned int n, const char *src)
{
    char *p = kmalloc(32, 0xcc0);
    memcpy(p, src, n);
    return p[0];
}

/* A branch dominates the sink but guards a FLAG, not the length n. The branch
 * condition's backward slice does not intersect the length slice, so the copy
 * is still unguarded from the length's perspective. Cap 64. */
E2E_CASE long pos_unguarded_flag_only_guard_cap64(unsigned int n, int flag, const char *src)
{
    char *p = malloc(64);
    if (flag)
        memcpy(p, src, n);
    return p[0];
}

/* Unguarded copy_from_user: a kernel sink, not just libc memcpy/memmove. The
 * length n is completely unconstrained. Cap 16. */
E2E_CASE long pos_unguarded_copy_from_user_cap16(unsigned int n, const void *u)
{
    char *p = malloc(16);
    copy_from_user(p, u, n);
    return p[0];
}

/* Null-check on the pointer, not the length. The branch dominates the sink but
 * does NOT mention n — the unguarded checker should fire. A null check is not a
 * bounds check. Cap 64. */
E2E_CASE long pos_unguarded_after_null_check_cap64(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (p != 0)
        memcpy(p, src, n);
    return p[0];
}

/* Unguarded memcpy into a struct field accessed via pointer parameter. The
 * destination is state->mac (16 bytes). Capacity is recovered from the gap
 * between consecutive PTRADD offsets on the same base. Cap 16. */
struct relay_state {
    long padding[19];        /* offsets 0..151 */
    char mac[16];            /* offset 152, 16 bytes */
    long next_field;         /* offset 168 — defines the gap */
};

E2E_CASE long pos_unguarded_struct_field_cap16(struct relay_state *state, unsigned int n,
                                     const char *src)
{
    state->next_field = 42;
    memcpy(state->mac, src, n);
    return state->mac[0];
}

/* A WRONG guard exists (128 > 64) and mentions n. The solver checker fires
 * (wrong bound), not the unguarded checker. This tests that the first-checker-
 * wins ordering works: solver is more specific and takes priority. The finding
 * is a confirmed wrong-bound overflow, not an unguarded copy. Cap 64. */
E2E_CASE long pos_wrong_guard_not_unguarded_cap64(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}
