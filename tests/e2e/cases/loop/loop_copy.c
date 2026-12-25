/* Loop-based copy overflow (6.8).
 * Manual byte-copy loops — reliable pcode shape across all architectures.
 * gcc inlines memcpy into similar loops at higher optimization levels.
 * use_buf() call after the loop prevents dead-store elimination. */
#include "../sink.h"

/* Positive: unchecked length drives loop iteration count.
   64-byte buffer, loop copies len bytes with no bound check. */
__attribute__((noinline))
E2E_CASE void pos_loop_copy_cap64(const char *src, unsigned int len)
{
    char buf[64];
    unsigned int i;
    for (i = 0; i < len; i++)
        buf[i] = src[i];
    use_buf(buf);
}

/* Negative: loop is bounded before entry.
   if (len > 64) return prevents overflow. */
__attribute__((noinline))
E2E_CASE void neg_loop_bounded_cap64(const char *src, unsigned int len)
{
    char buf[64];
    unsigned int i;
    if (len > 64)
        return;
    for (i = 0; i < len; i++)
        buf[i] = src[i];
    use_buf(buf);
}

/* Positive: multi-byte copy per iteration (4 bytes).
   16-byte buffer, copies 4*len bytes. */
__attribute__((noinline))
E2E_CASE void pos_loop_copy_wide_cap16(
    const unsigned int *src, unsigned int count)
{
    unsigned int buf[4]; /* 16 bytes */
    unsigned int i;
    for (i = 0; i < count; i++)
        buf[i] = src[i];
    use_buf(buf);
}

/* Positive: guard exists but is too loose (128 > 64).
   Z3 should prove guard permits overflow with witness. */
__attribute__((noinline))
E2E_CASE void pos_loop_partial_guard_cap64(const char *src, unsigned int len)
{
    char buf[64];
    unsigned int i;
    if (len > 128)
        return;
    for (i = 0; i < len; i++)
        buf[i] = src[i];
    use_buf(buf);
}
