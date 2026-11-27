/* Integer overflow in allocation size — CWE-190 test cases.
 * Tests that unchecked multiplication/addition in allocator size arguments
 * is detected as a wrapping vulnerability. */
#include "../sink.h"

/* Multiplication overflow: malloc(count * 16), no guard on count.
 * When count is large, count*16 wraps to a small value. */
E2E_CASE long pos_int_overflow_mult(unsigned int count, const char *src)
{
    unsigned int size = count * 16;
    char *buf = malloc(size);
    memcpy(buf, src, count * 16);
    return buf[0];
}

/* Addition overflow: malloc(base + 64), no guard on base.
 * When base is close to UINT_MAX, base+64 wraps to a small value. */
E2E_CASE long pos_int_overflow_add(unsigned int base, const char *src)
{
    unsigned int total = base + 64;
    char *buf = malloc(total);
    memcpy(buf, src, base + 64);
    return buf[0];
}

/* Product allocator with variable count: kcalloc(count, 32, flags).
 * Compiler may lower to malloc(count*32). Either way, the product wraps. */
E2E_CASE long pos_int_overflow_kcalloc(unsigned int count, const char *src)
{
    char *buf = kcalloc(count, 32, 0);
    memcpy(buf, src, count * 32);
    return buf[0];
}

/* Guarded multiplication: count < 1000, so count*16 < 16000 < 2^32. Safe. */
E2E_CASE long neg_int_overflow_guarded(unsigned int count, const char *src)
{
    if (count >= 1000)
        return -1;
    char *buf = malloc(count * 16);
    memcpy(buf, src, count * 16);
    return buf[0];
}

/* Multiplication by 1: no wrap possible. */
E2E_CASE long neg_int_overflow_trivial(unsigned int count, const char *src)
{
    char *buf = malloc(count * 1);
    memcpy(buf, src, count);
    return buf[0];
}
