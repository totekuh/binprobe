/* Comparison sinks — read OOB of the first buffer.
 * memcmp/strncmp/strncasecmp/bcmp: length at arg 2, buffer at arg 0. */
#include "../sink.h"

/* memcmp reads from 16B buffer, guard permits 64. OOB read. */
E2E_CASE long pos_memcmp_cap16(unsigned int n)
{
    char *p = malloc(16);
    char *q = malloc(256);
    if (n <= 64)
        return memcmp(p, q, n);
    return 0;
}

/* strncmp reads from 16B buffer, guard permits 64. */
E2E_CASE long pos_strncmp_cap16(unsigned int n)
{
    char *p = malloc(16);
    char *q = malloc(256);
    if (n <= 64)
        return strncmp(p, q, n);
    return 0;
}

/* bcmp reads from 16B buffer, guard permits 64. */
E2E_CASE long pos_bcmp_cap16(unsigned int n)
{
    char *p = malloc(16);
    char *q = malloc(256);
    if (n <= 64)
        return bcmp(p, q, n);
    return 0;
}

/* Negative: memcmp with tight guard (n <= 16, capacity 16). No overflow. */
E2E_CASE long neg_memcmp_tight(unsigned int n)
{
    char *p = malloc(16);
    char *q = malloc(256);
    if (n <= 16)
        return memcmp(p, q, n);
    return 0;
}
