/* Struct-field destination STORE patterns.
 * Negative: direct STORE writes that stay within the guarded bound must not
 * be flagged by the active checkers. */
#include "../sink.h"

/* Negative: direct buffer writes all within guard. Offsets [0,4,8,12],
   extent=16, guard=16. No gap. */
__attribute__((noinline, optimize("O0")))
E2E_CASE long neg_struct_field_stores_within(
    char *buf, const char *src, unsigned int len)
{
    if (len >= 16) {
        *(int *)(buf + 0)  = 0x41414141;
        *(int *)(buf + 4)  = 0x42424242;
        *(int *)(buf + 8)  = 0x43434343;
        *(int *)(buf + 12) = 0x44444444;
    }
    return (long)buf;
}
