/* Noreturn function modeling test cases.
 *
 * Tests that binprobe correctly prunes dead paths through noreturn calls
 * (longjmp, exit, abort, __assert_fail) so that guards preceding them
 * are recognized as dominating the post-guard code.
 *
 * Without noreturn modeling, the longjmp/exit block's fall-through edge
 * provides an alternative path, preventing the guard's successor from
 * dominating the sink — making the guard invisible to the detector.
 */
#include "sink.h"

/* --- noreturn function stubs --- */

typedef int jmp_buf[16];

int setjmp(jmp_buf env)
{
    (void)env;
    return 0;
}

void longjmp(jmp_buf env, int val)
{
    (void)env;
    (void)val;
    for (;;)
        ;
}

void exit(int status)
{
    (void)status;
    for (;;)
        ;
}

void abort(void)
{
    for (;;)
        ;
}

void __assert_fail(const char *expr, const char *file,
                   unsigned int line, const char *func)
{
    (void)expr;
    (void)file;
    (void)line;
    (void)func;
    for (;;)
        ;
}

/* --- POSITIVE: guard allows too much, noreturn on error path irrelevant --- */

/* longjmp on failure, but the success path's guard still admits 128 bytes into
 * a 64-byte buffer. Noreturn modeling prunes the failure path correctly, but
 * the overflow on the success path remains. */
__attribute__((optimize("O0")))
E2E_CASE long pos_noreturn_overflow_cap64(unsigned int n, const char *src)
{
    jmp_buf env;
    if (setjmp(env) != 0)
        return -1;
    char *p = malloc(64);
    if (n > 256) {
        longjmp(env, 1);
    }
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* --- NEGATIVE: guard is correct, noreturn path proves it --- */

/* if (len > 64) longjmp(env, 1) — after longjmp is dead, len <= 64 dominates
 * the memcpy into a 64-byte buffer. Safe. */
__attribute__((optimize("O0")))
E2E_CASE long neg_noreturn_longjmp_guard(unsigned int len, const char *src)
{
    jmp_buf env;
    if (setjmp(env) != 0)
        return -1;
    char *p = malloc(64);
    if (len > 64) {
        longjmp(env, 1);
    }
    memcpy(p, src, len);
    return p[0];
}

/* Same pattern with exit(1) instead of longjmp. */
__attribute__((optimize("O0")))
E2E_CASE long neg_noreturn_exit_guard(unsigned int len, const char *src)
{
    char *p = malloc(64);
    if (len > 64) {
        exit(1);
    }
    memcpy(p, src, len);
    return p[0];
}

/* Same pattern with abort(). */
__attribute__((optimize("O0")))
E2E_CASE long neg_noreturn_abort_guard(unsigned int len, const char *src)
{
    char *p = malloc(64);
    if (len > 64) {
        abort();
    }
    memcpy(p, src, len);
    return p[0];
}

/* __assert_fail as guard. if (!ptr) __assert_fail(...) then memcpy.
 * The assert-fail path is dead, so ptr is known non-null and the guard
 * on len (separate check) dominates the sink. */
__attribute__((optimize("O0")))
E2E_CASE long neg_noreturn_assert_guard(unsigned int len, const char *src)
{
    char *p = malloc(64);
    if (!p) {
        __assert_fail("p != NULL", __FILE__, __LINE__, __func__);
    }
    if (len > 64) {
        __assert_fail("len <= 64", __FILE__, __LINE__, __func__);
    }
    memcpy(p, src, len);
    return p[0];
}
