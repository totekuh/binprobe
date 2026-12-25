/* Integer overflow trigger-value test cases — CWE-190.
 * Tests that min_trigger_value differentiates easy-to-trigger from
 * hard-to-trigger integer overflows, plus shift and constant-only variants. */
#include "../sink.h"

/* Large constant multiplier: malloc(count * 0x1000).
 * Wrap triggers at count > 0x100000 (on 32-bit), which is a relatively low
 * threshold — this is a realistic vulnerability. */
__attribute__((optimize("O0")))
E2E_CASE long pos_int_overflow_large_const(unsigned int count, const char *src)
{
    unsigned int size = count * 0x1000;
    char *buf = malloc(size);
    memcpy(buf, src, size);
    return buf[0];
}

/* Addition with large addend: malloc(size + 0xFFFFF000).
 * Wraps when size > 0x1000 (very low trigger). */
__attribute__((optimize("O0")))
E2E_CASE long pos_int_overflow_add_large(unsigned int size, const char *src)
{
    unsigned int total = size + 0xFFFFF000u;
    char *buf = malloc(total);
    memcpy(buf, src, total);
    return buf[0];
}

/* Left shift overflow: malloc(count << 12).
 * Equivalent to count * 4096 — wraps at count > 0x100000. */
__attribute__((optimize("O0")))
E2E_CASE long pos_int_overflow_shift(unsigned int count, const char *src)
{
    unsigned int size = count << 12;
    char *buf = malloc(size);
    memcpy(buf, src, size);
    return buf[0];
}

/* Both operands constant: malloc(64 * 128) = malloc(8192).
 * No variable input means no overflow is possible — should NOT fire. */
__attribute__((optimize("O0")))
E2E_CASE long neg_int_overflow_const_only(const char *src)
{
    char *buf = malloc(64 * 128);
    memcpy(buf, src, 64);
    return buf[0];
}

/* Small constant multiplier: malloc(count * 2).
 * Wrap triggers only at count > 0x80000000 — extremely high threshold,
 * but Z3 can still prove it wraps. Should fire (pos). */
__attribute__((optimize("O0")))
E2E_CASE long pos_int_overflow_small_const(unsigned int count, const char *src)
{
    unsigned int size = count * 2;
    char *buf = malloc(size);
    memcpy(buf, src, size);
    return buf[0];
}

/* Guarded shift: count < 256, so count << 12 < 0x100000.  Safe. */
__attribute__((optimize("O0")))
E2E_CASE long neg_int_overflow_guarded_shift(unsigned int count, const char *src)
{
    if (count >= 256)
        return -1;
    unsigned int size = count << 12;
    char *buf = malloc(size);
    memcpy(buf, src, size);
    return buf[0];
}
