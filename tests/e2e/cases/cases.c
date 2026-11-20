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

/* A struct whose single pointer field holds an allocated buffer. Used by the
 * field-matched capacity case below. */
struct Sfm {
    char *buf;
};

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

/* Field-matched capacity (the reference-bug shape): the copy destination is
 * loaded from a struct field, and the allocation that fills that field is
 * textually *after* the sink. The buffer therefore cannot share the alloc's SSA
 * return value (that would fire the direct tier), so the link is made purely by
 * field identity — store-into-field intersected with load-from-field, which is
 * order-independent. Capacity 64, guard permits 256. */
long pos_field_matched_cap64(struct Sfm *s, const void *src, unsigned int n)
{
    if (n <= 0x100)
        memcpy(s->buf, src, n);
    s->buf = kmalloc(64, 0xcc0);
    return s->buf[0];
}

/* kcalloc(count=8, size=16): capacity is the product (128). Both operands are
 * constant, so the count*size path recovers 128. Guard permits 256. */
long pos_kcalloc_cap128(unsigned int n, const char *src)
{
    char *p = kcalloc(8, 16, 0);
    if (n <= 256)
        memcpy(p, src, n);
    return p[0];
}

/* snprintf: the bounding length is arg1 (the size), not arg2 — exercises a
 * non-2 length index. Buffer holds 16, guard permits 64. */
long pos_snprintf_cap16(unsigned int sz, const char *src)
{
    char *p = malloc(16);
    if (sz <= 64)
        snprintf(p, sz, "%s", src);
    return p[0];
}

/* strncpy into a 16B buffer, guard permits 64. */
long pos_strncpy_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n <= 64)
        strncpy(p, src, n);
    return p[0];
}

/* devm_kmalloc(dev, size, flags): the size is arg1, with the struct device at
 * arg0 and GFP flags at arg2. The arg-aware spec must read 64 from arg1 — not
 * the device pointer or the flags constant. The _cap64 assertion fails if the
 * wrong argument is read. Guard permits 128. */
long pos_devm_kmalloc_cap64(void *dev, unsigned int n, const char *src)
{
    char *p = devm_kmalloc(dev, 64, 0xcc0);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* strscpy into a 16B buffer, guard permits 64 — a newly covered sink. */
long pos_strscpy_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n <= 64)
        strscpy(p, src, n);
    return p[0];
}

/* Guard on the FALSE edge: the early return removes n > 64, so the memcpy runs
 * only when n <= 64 — an upper bound of 64 over a 16B buffer. Exercises branch
 * polarity (the admitted max comes from the fall-through, not the taken edge). */
long pos_guard_false_branch_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n > 64)
        return 0;
    memcpy(p, src, n);
    return p[0];
}

/* Unknown allocator wrapper with a single constant size (the real-driver shape,
 * e.g. RTMP_AllocateFragPacketBuffer(2048)). Matched only by the "alloc" name
 * heuristic; the lone constant 64 is the capacity, guard permits 128. */
long pos_unknown_wrapper_const_cap64(unsigned int n, const char *src)
{
    char *p = acme_alloc(64);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* copy_to_user(user, kernel, n): the bounded buffer is the KERNEL source at
 * arg1, not the user destination at arg0. Capacity 16 (the kernel buffer),
 * guard permits 64 — an over-read of kernel memory. */
long pos_copy_to_user_cap16(unsigned int n, void *u)
{
    char *p = malloc(16);
    if (n <= 64)
        copy_to_user(u, p, n);
    return p[0];
}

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
__attribute__((optimize("O0")))
long pos_compound_and_guard_cap16(unsigned int n, int flag, const char *src)
{
    char *p = malloc(16);
    if ((n <= 64) & (flag != 0))
        memcpy(p, src, n);
    return p[0];
}

/* --- negatives: no overflow ---------------------------------------------- */

/* OR-guarded sink: (n <= 64) OR (flag != 0) with the copy on the true edge.
 * Bitwise | at -O0 forms a single CBRANCH on a BOOL_OR. The solver encodes the
 * OR natively and correctly identifies that n = 64 satisfies the first disjunct
 * (n <= 64) and overflows the 16-byte buffer — a real overflow, even though the
 * OR could also be satisfied by the flag disjunct alone. Capacity 16, guard
 * permits 64. Exercises solver's OR-condition handling end to end. */
__attribute__((optimize("O0")))
long pos_or_guard_cap16(unsigned int n, int flag, const char *src)
{
    char *p = malloc(16);
    if ((n <= 64) | (flag != 0))
        memcpy(p, src, n);
    return p[0];
}

/* Lower-bound guard: n >= 16 is a minimum check, not an upper bound, so no
 * overflow can be proven even though the buffer holds only 8 bytes. */
long neg_lower_bound_guard(unsigned int n, const char *src)
{
    char *p = malloc(8);
    if (n >= 16)
        memcpy(p, src, n);
    return p[0];
}

/* Copy into a caller-provided buffer with an unrelated scratch local present.
 * The scratch array's size must NOT be borrowed as the (unknown) capacity of
 * the parameter buffer `buf`. */
long neg_scratch_local_caller_buf(char *buf, unsigned int n, const char *src)
{
    char tmp[64];
    tmp[n & 63] = src[0];
    if (n <= 0x400)
        memcpy(buf, src, n);
    return buf[0] + tmp[0];
}

/* Unknown wrapper whose VARIABLE argument is the buffer size and whose only
 * constant (0x20) is a flag. The copied length n is that same variable, so the
 * buffer is n bytes and the copy fits — the flag must never be read as the
 * capacity. The detector sees the length derive from the wrapper's variable arg
 * and declines to trust the constant, so nothing fires. */
long neg_unknown_wrapper_flag(unsigned int n, const char *src)
{
    char *p = acme_alloc2(n, 0x20);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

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

/* No guard: the copy length is completely unconstrained. No dominating branch
 * mentions n, so the UnguardedCopyChecker fires. This is the "missing bounds
 * check" bug class (CVE-2026-20465 style). Capacity 64. */
long pos_unguarded_copy_cap64(unsigned int n, const char *src)
{
    char *p = malloc(64);
    memmove(p, src, n);
    return p[0];
}

/* Correctly guarded variable-length copy: the guard is tight (n <= 64 into a
 * 64B buffer). Neither checker should fire: the solver sees the guard is correct
 * (unsat), and the unguarded checker sees the branch mentions n (guarded). */
long neg_guarded_variable_len(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 64)
        memmove(p, src, n);
    return p[0];
}

/* Unguarded copy with kmalloc + memcpy (not malloc/memmove): tests that the
 * unguarded checker fires regardless of which allocator/sink pair. Cap 32. */
long pos_unguarded_memcpy_cap32(unsigned int n, const char *src)
{
    char *p = kmalloc(32, 0xcc0);
    memcpy(p, src, n);
    return p[0];
}

/* A branch dominates the sink but guards a FLAG, not the length n. The branch
 * condition's backward slice does not intersect the length slice, so the copy
 * is still unguarded from the length's perspective. Cap 64. */
long pos_unguarded_flag_only_guard_cap64(unsigned int n, int flag, const char *src)
{
    char *p = malloc(64);
    if (flag)
        memcpy(p, src, n);
    return p[0];
}

/* Unguarded copy_from_user: a kernel sink, not just libc memcpy/memmove. The
 * length n is completely unconstrained. Cap 16. */
long pos_unguarded_copy_from_user_cap16(unsigned int n, const void *u)
{
    char *p = malloc(16);
    copy_from_user(p, u, n);
    return p[0];
}

/* Copy into a parameter buffer with no allocation anywhere. No capacity can be
 * recovered, so neither checker fires — no finding, not even unguarded. */
long neg_unguarded_no_alloc(char *buf, unsigned int n, const char *src)
{
    memcpy(buf, src, n);
    return buf[0];
}

/* A WRONG guard exists (128 > 64) and mentions n. The solver checker fires
 * (wrong bound), not the unguarded checker. This tests that the first-checker-
 * wins ordering works: solver is more specific and takes priority. The finding
 * is a confirmed wrong-bound overflow, not an unguarded copy. Cap 64. */
long pos_wrong_guard_not_unguarded_cap64(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* Null-check on the pointer, not the length. The branch dominates the sink but
 * does NOT mention n — the unguarded checker should fire. A null check is not a
 * bounds check. Cap 64. */
long pos_unguarded_after_null_check_cap64(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (p != 0)
        memcpy(p, src, n);
    return p[0];
}

/* --- new sink variants ---------------------------------------------------- */

/* stpncpy into a 16B buffer, guard permits 64. */
long pos_stpncpy_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n <= 64)
        stpncpy(p, src, n);
    return p[0];
}

/* vsnprintf into a 16B buffer, guard permits 64. */
long pos_vsnprintf_cap16(unsigned int sz, const char *src)
{
    char *p = malloc(16);
    if (sz <= 64)
        vsnprintf(p, sz, "%s", (void *)0);
    return p[0];
}

/* --- I/O sinks: write into buffer ---------------------------------------- */

/* recv into a 16B buffer, guard permits 64. Network input — attacker controls
 * length, highest-risk I/O sink. */
long pos_recv_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        recv(fd, p, n, 0);
    return p[0];
}

/* recvfrom into a 16B buffer, guard permits 64. */
long pos_recvfrom_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        recvfrom(fd, p, n, 0, (void *)0, (void *)0);
    return p[0];
}

/* read into a 32B buffer, guard permits 128. */
long pos_read_cap32(unsigned int n, int fd)
{
    char *p = malloc(32);
    if (n <= 128)
        read(fd, p, n);
    return p[0];
}

/* pread into a 32B buffer, guard permits 128. */
long pos_pread_cap32(unsigned int n, int fd)
{
    char *p = malloc(32);
    if (n <= 128)
        pread(fd, p, n, 0);
    return p[0];
}

/* fgets into a 16B buffer, guard permits 64. Length is arg1 (size). */
long pos_fgets_cap16(int sz)
{
    char *p = malloc(16);
    if (sz <= 64)
        fgets(p, sz, (void *)0);
    return p[0];
}

/* --- I/O sinks: read from buffer (OOB read) ------------------------------ */

/* write from a 16B buffer, guard permits 64. OOB read of source. */
long pos_write_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        write(fd, p, n);
    return p[0];
}

/* send from a 16B buffer, guard permits 64. */
long pos_send_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        send(fd, p, n, 0);
    return p[0];
}

/* sendto from a 16B buffer, guard permits 64. */
long pos_sendto_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        sendto(fd, p, n, 0, (void *)0, 0);
    return p[0];
}

/* --- negatives for new sinks --------------------------------------------- */

/* recv with exact guard: guard == capacity, no overflow. */
long neg_recv_exact(unsigned int n, int fd)
{
    char *p = malloc(64);
    if (n <= 64)
        recv(fd, p, n, 0);
    return p[0];
}

/* read with no allocation: no capacity recoverable, no finding. */
long neg_read_no_alloc(char *buf, unsigned int n, int fd)
{
    read(fd, buf, n);
    return buf[0];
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

/* False link: the guard bounds `other`, but the copied length is `n`. The two
 * backward slices share no varnode, so the guard does not bound this length and
 * no candidate is emitted. Guards against the shared-varnode link over-firing. */
long neg_false_link(const char *src, unsigned int n, unsigned int other)
{
    char buf[64];
    if (other <= 0x1000)
        memcpy(buf, src, n);
    return buf[0];
}

/* kcalloc(8, 16) = 128, guard equals capacity: max admitted length == 128 is a
 * safe fit (exercises count*size feeding the exclusive-bound gate). */
long neg_kcalloc_exact(unsigned int n, const char *src)
{
    char *p = kcalloc(8, 16, 0);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* kcalloc with a variable count: the count is not constant, so no capacity is
 * recovered (both count and size must be constant) and nothing is flagged. */
long neg_kcalloc_var(unsigned int n, const char *src)
{
    char *p = kcalloc(n, 16, 0);
    if (n <= 256)
        memcpy(p, src, n);
    return p[0];
}
