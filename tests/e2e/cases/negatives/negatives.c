/* Negative cases: none of these should produce a confirmed overflow.
 * Guards are correct, capacity is unrecoverable, or the guard does not
 * bound the copied length. */
#include "sink.h"

/* Copy into a caller-provided buffer with an unrelated scratch local present.
 * The scratch array's size must NOT be borrowed as the (unknown) capacity of
 * the parameter buffer `buf`. */
E2E_CASE long neg_scratch_local_caller_buf(char *buf, unsigned int n, const char *src)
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
E2E_CASE long neg_unknown_wrapper_flag(unsigned int n, const char *src)
{
    char *p = acme_alloc2(n, 0x20);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* Guard equals capacity. */
E2E_CASE long neg_exact_guard(unsigned int n, const char *src)
{
    char *p = malloc(128);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* Exclusive bound of capacity+1 admits at most capacity. */
E2E_CASE long neg_exclusive_boundary(unsigned int n, const char *src)
{
    char *p = malloc(128);
    if (n < 129)
        memcpy(p, src, n);
    return p[0];
}

/* Correctly guarded variable-length copy: the guard is tight (n <= 64 into a
 * 64B buffer). Neither checker should fire: the solver sees the guard is correct
 * (unsat), and the unguarded checker sees the branch mentions n (guarded). */
E2E_CASE long neg_guarded_variable_len(unsigned int n, const char *src)
{
    char *p = malloc(64);
    if (n <= 64)
        memmove(p, src, n);
    return p[0];
}

/* Copy into a parameter buffer with no allocation anywhere. No capacity can be
 * recovered, so neither checker fires — no finding, not even unguarded. */
E2E_CASE long neg_unguarded_no_alloc(char *buf, unsigned int n, const char *src)
{
    memcpy(buf, src, n);
    return buf[0];
}

/* recv with exact guard: guard == capacity, no overflow. */
E2E_CASE long neg_recv_exact(unsigned int n, int fd)
{
    char *p = malloc(64);
    if (n <= 64)
        recv(fd, p, n, 0);
    return p[0];
}

/* read with no allocation: no capacity recoverable, no finding. */
E2E_CASE long neg_read_no_alloc(char *buf, unsigned int n, int fd)
{
    read(fd, buf, n);
    return buf[0];
}

/* kmalloc(n << 5, 0x20): size is variable; the flags constant 0x20 must never
 * be read as the capacity (the regression that started this work). */
E2E_CASE long neg_kmalloc_flags(unsigned int n, const char *src)
{
    if (n > 0x4b)
        return -1;
    char *p = kmalloc(n << 5, 0x20);
    memset(p, 0, n << 5);
    return p[0];
}

/* Correct guard into a stack buffer. */
E2E_CASE long neg_stack_ok(unsigned int n, const char *src)
{
    char buf[128];
    if (n <= 128)
        memcpy(buf, src, n);
    return buf[0];
}

/* False link: the guard on `other` must NOT be linked to `n`. A separate tight
 * guard on `n` keeps this a true negative (no overflow). Tests that the
 * shared-varnode link does not over-fire on the unrelated `other` guard. */
E2E_CASE long neg_false_link(const char *src, unsigned int n, unsigned int other)
{
    char buf[64];
    if (n <= 64 && other <= 0x1000)
        memcpy(buf, src, n);
    return buf[0];
}

/* kcalloc(8, 16) = 128, guard equals capacity: max admitted length == 128 is a
 * safe fit (exercises count*size feeding the exclusive-bound gate). */
E2E_CASE long neg_kcalloc_exact(unsigned int n, const char *src)
{
    char *p = kcalloc(8, 16, 0);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* kcalloc with a variable count: the count is not constant, so no capacity is
 * recovered (both count and size must be constant) and nothing is flagged. */
E2E_CASE long neg_kcalloc_var(unsigned int n, const char *src)
{
    if (n > 256)
        return -1;
    char *p = kcalloc(n, 16, 0);
    memcpy(p, src, n);
    return p[0];
}

/* Wide-char with exact guard — n < 17 admits at most 16, which fits the 16B
 * buffer. The exclusive compare means max == capacity, so the solver returns
 * unsat. No overflow. */
E2E_CASE long neg_wmemcpy_exact(unsigned int n, const void *src)
{
    char *p = malloc(16);
    if (n < 17)
        wmemcpy(p, src, n);
    return p[0];
}

/* fread: elem_size=4, count guarded at 4, buffer=16B. Max bytes = 4 * 4 = 16
 * == capacity. Exact fit, no overflow. */
E2E_CASE long neg_fread_exact(unsigned int count, void *fp)
{
    char *p = malloc(16);
    if (count < 5)
        fread(p, 4, count, fp);
    return p[0];
}

/* fread: both size and count are variable — the detector cannot reason about
 * the product without at least one constant factor. No finding. */
E2E_CASE long neg_fread_both_variable(unsigned int size, unsigned int count, void *fp)
{
    char *p = malloc(16);
    if (count <= 64)
        fread(p, size, count, fp);
    return p[0];
}

/* fwrite: elem_size=1, count guarded at 16, buffer=16B. Max bytes = 16 * 1 = 16
 * == capacity. No OOB read. */
E2E_CASE long neg_fwrite_exact(unsigned int count, void *fp)
{
    char *p = malloc(16);
    if (count < 17)
        fwrite(p, 1, count, fp);
    return p[0];
}

/* Compound AND where the tighter bound matches capacity. Uses unsigned
 * comparisons so signed wrap is not a factor — the test is about compound
 * AND, not signed guards. O0 keeps both conditions in a single BOOL_AND
 * CBRANCH; at -O1 the compiler splits the && into two branches, and the
 * solver sees the upper bound alone (which is tight → no overflow). */
E2E_CASE __attribute__((optimize("O0")))
long neg_compound_and_both_bound(unsigned long n, char *src)
{
    char *p = malloc(128);
    if (n > 0 && n <= 128)
        memcpy(p, src, n);
    return 0;
}

/* copy_to_user with correct guard matching the kernel source buffer capacity.
 * SINK_DEST maps copy_to_user dest to arg 1 (kernel buffer). */
E2E_CASE long neg_copy_to_user_ok(unsigned long n, void *user, char *src)
{
    char *kbuf = malloc(16);
    memcpy(kbuf, src, 16);
    if (n <= 16)
        copy_to_user(user, kbuf, n);
    return 0;
}

/* devm_kcalloc exact fit: device at arg0, count=arg1, size=arg2.
 * 8 * 16 = 128 bytes. Guard matches capacity. */
E2E_CASE long neg_devm_kcalloc_exact(unsigned long n, char *src, void *dev)
{
    char *p = devm_kcalloc(dev, 8, 16, 0);
    if (n <= 128)
        memcpy(p, src, n);
    return 0;
}

/* strscpy with correct guard matching capacity. */
E2E_CASE long neg_strscpy_exact(unsigned long n, char *src)
{
    char *p = malloc(64);
    if (n <= 64)
        strscpy(p, src, n);
    return 0;
}

/* strlcpy with correct guard matching capacity. */
E2E_CASE long neg_strlcpy_ok(unsigned long n, char *src)
{
    char *p = malloc(64);
    if (n <= 64)
        strlcpy(p, src, n);
    return 0;
}

/* NUL-terminated sink: strcpy has no length argument, so find_sinks skips it.
 * No candidate should be emitted for this function at all. */
E2E_CASE long neg_strcpy_no_finding(char *src)
{
    char *p = malloc(64);
    strcpy(p, src);
    return 0;
}

/* Correct signed guard: signed int n with tight upper bound matching capacity.
 * Must NOT fire — guard is correct even though the type is signed. */
E2E_CASE long neg_signed_guard_correct(int n)
{
    char *buf = (char *)malloc(64);
    if (n > 0 && n <= 64)
        memcpy(buf, buf, n);
    return 0;
}

/* NUL-terminated sink: sprintf has no length argument, so find_sinks skips it.
 * Same as strcpy — no candidate should be emitted. */
E2E_CASE long neg_sprintf_no_finding(char *src)
{
    char *p = malloc(64);
    sprintf(p, "%s", src);
    return 0;
}
