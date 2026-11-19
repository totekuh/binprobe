/* End-to-end detector cases, compiled to a MIPS:LE:32 shared object and run
 * through the real pipeline (ghidra-decomp --pcode -> detect -> Z3 verify).
 *
 * Naming is the contract the test asserts on:
 *   pos_*  must be reported as a Z3-CONFIRMED overflow.
 *   neg_*  must NOT be confirmed (ideally no candidate at all).
 * A trailing ``_cap<N>`` pins the capacity the detector must recover (bytes).
 *
 * Each function is exported (named) and returns a value derived from the
 * destination, so neither the allocation, the guard, nor the copy is eliminated
 * as dead code. Lengths are runtime parameters and sources are pointers, so the
 * copy cannot be folded away. Sinks/allocators are defined in stubs.c and so
 * stay named direct calls. All names are public libc/kernel symbols (plus the
 * generic out-param helper alloc_buf) — nothing is driver-specific. */
#include "sink.h"

/* --- positives: guard admits more than the buffer holds ------------------ */

/* malloc(64), guard permits ~128 -> heap overflow. Direct return->dest link. */
long pos_malloc_memcpy_cap64(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* The guard bounds a SUM that shares only a sub-term with the copied length
 * (a <= 128 written as a+b <= b+128, b read through a volatile so it is not
 * cancelled). This is the shared-varnode link, the core gotcha. */
long pos_sum_guard_memmove_cap64(unsigned int a, const char *src)
{
    static volatile unsigned int bias;
    unsigned int b = bias;
    char *p = malloc(64);
    if (a + b <= b + 128)
        memmove(p, src, a);
    return p[0];
}

/* posix_memalign: size is arg2 (=64); the align arg must not be read as size. */
long pos_posix_memalign_cap64(unsigned int n, const char *src)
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
long pos_outparam_void_cap64(unsigned int n, const char *src)
{
    void *p = 0;
    alloc_buf(&p, 64);
    if (n <= 128)
        memcpy(p, src, n);
    return ((char *)p)[0];
}

/* Signed guard: a negative length passes (int)n <= 128 yet reads as a huge
 * size_t at the copy. Exercises the Z3 signed-wrap path. */
long pos_signed_guard_wrap_cap64(int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 128)
        memcpy(p, src, (unsigned int)n);
    return p[0];
}

/* kmalloc(32, flags): size is arg0, the GFP flags in arg1 must be ignored. */
long pos_kmalloc_const_cap32(unsigned int n, const char *src)
{
    char *p = kmalloc(32, 0xcc0);
    if (n <= 64)
        memcpy(p, src, n);
    return p[0];
}

/* copy_from_user into a 16B buffer, guard permits 64. */
long pos_copy_from_user_cap16(unsigned int n, const void *u)
{
    char *p = malloc(16);
    if (n <= 64)
        copy_from_user(p, u, n);
    return p[0];
}

/* --- negatives: no overflow ---------------------------------------------- */

/* Guard equals capacity. */
long neg_exact_guard(unsigned int n, const char *src)
{
    char *p = malloc(128);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* Exclusive bound of capacity+1 admits at most capacity. */
long neg_exclusive_boundary(unsigned int n, const char *src)
{
    char *p = malloc(128);
    if (n < 129)
        memcpy(p, src, n);
    return p[0];
}

/* No guard: an unbounded length cannot be flagged. */
long neg_variable_len(unsigned int n, const char *src)
{
    char *p = malloc(64);
    memmove(p, src, n);
    return p[0];
}

/* kmalloc(n << 5, 0x20): size is variable; the flags constant 0x20 must never
 * be read as the capacity (the regression that started this work). */
long neg_kmalloc_flags(unsigned int n, const char *src)
{
    char *p = kmalloc(n << 5, 0x20);
    if (n <= 0x4b)
        memset(p, 0, n << 5);
    return p[0];
}

/* Correct guard into a stack buffer. */
long neg_stack_ok(unsigned int n, const char *src)
{
    char buf[128];
    if (n <= 128)
        memcpy(buf, src, n);
    return buf[0];
}
