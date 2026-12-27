/* Basic guard cases: single-compare guards with various allocator/sink combos.
 * Each function has a wrong upper-bound guard that admits more than the buffer. */
#include "sink.h"

/* malloc(64), guard permits ~128 -> heap overflow. Direct return->dest link. */
E2E_CASE long pos_malloc_memcpy_cap64(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* The guard bounds a SUM that shares only a sub-term with the copied length
 * (a <= 128 written as a+b <= b+128, b read through a volatile so it is not
 * cancelled). This is the shared-varnode link, the core gotcha. The bound side
 * is b+128 where b is a volatile LOAD; partial fold recovers the constant
 * addend 128 > capacity 64 → guard_mismatch. */
E2E_CASE long pos_sum_guard_memmove_cap64(unsigned int a, const char *src)
{
    static volatile unsigned int bias;
    unsigned int b = bias;
    char *p = malloc(64);
    if (a + b <= b + 128)
        memmove(p, src, a);
    return p[0];
}

/* posix_memalign: size is arg2 (=64); the align arg must not be read as size. */
E2E_CASE long pos_posix_memalign_cap64(unsigned int n, const char *src)
{
    void *p = 0;
    if (posix_memalign(&p, 16, 64) != 0)
        return 0;
    if (n <= 128)
        memcpy(p, src, n);
    return ((char *)p)[0];
}

/* Out-param allocator (void return, buffer via &p): capacity linked through
 * Ghidra's INDIRECT model, not a return value. */
E2E_CASE long pos_outparam_void_cap64(unsigned int n, const char *src)
{
    void *p = 0;
    alloc_buf(&p, 64);
    if (n <= 128)
        memcpy(p, src, n);
    return ((char *)p)[0];
}

/* Signed guard: a negative length passes (int)n <= 128 yet reads as a huge
 * size_t at the copy. Exercises the Z3 signed-wrap path. */
E2E_CASE long pos_signed_guard_wrap_cap64(int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 128)
        memcpy(p, src, (unsigned int)n);
    return p[0];
}

/* Guard on the FALSE edge: the early return removes n > 64, so the memcpy runs
 * only when n <= 64 — an upper bound of 64 over a 16B buffer. Exercises branch
 * polarity (the admitted max comes from the fall-through, not the taken edge). */
E2E_CASE long pos_guard_false_branch_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n > 64)
        return 0;
    memcpy(p, src, n);
    return p[0];
}

/* Lower-bound guard: n >= 16 is a minimum check, not an upper bound.
 * The copy length is unconstrained from above — overflow is trivial. */
E2E_CASE long pos_lower_bound_guard_cap8(unsigned int n, const char *src)
{
    char *p = malloc(8);
    if (n >= 16)
        memcpy(p, src, n);
    return p[0];
}

/* memset as the sole copy sink — no memcpy/memmove in this function. */
E2E_CASE long pos_memset_only_cap32(unsigned long n)
{
    char *p = malloc(32);
    if (n <= 64)
        memset(p, 0, n);
    return p[0];
}

/* Stack buffer overflow: guard admits 256 into 128-byte stack local.
 * No heap allocation — exercises _stack_local_capacity path. */
E2E_CASE long pos_stack_overflow_cap128(unsigned int n, const char *src)
{
    char buf[128];
    if (n <= 256)
        memcpy(buf, src, n);
    return buf[0];
}

/* Dest offset from alloc base: malloc(64), copy into p+32.
 * Effective capacity is 32, guard permits 64 -> overflow. */
E2E_CASE long pos_offset_dest_cap32(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 64)
        memcpy(p + 32, src, n);
    return p[0];
}

/* Helper function returning a guard constant. Interprocedural slice
 * must follow into get_guard_cap to recover the constant 64, then
 * the solver proves 64 > 32 (the buffer capacity). */
__attribute__((noinline)) static int get_guard_cap(void) { return 64; }

E2E_CASE long pos_helper_guard_cap32(unsigned int n, const char *src)
{
    char *buf = malloc(32);
    if (n <= (unsigned int)get_guard_cap())
        memcpy(buf, src, n);
    return buf[0];
}
