/* Wide-char sink cases: wmemcpy, wmemmove, wmemset, wcsncpy, wcsncat.
 * Each copies into a too-small buffer with a wrong upper-bound guard. */
#include "sink.h"

/* wmemcpy into a 16B buffer, guard permits 64. */
E2E_CASE long pos_wmemcpy_cap16(unsigned int n, const void *src)
{
    char *p = malloc(16);
    if (n <= 64)
        wmemcpy(p, src, n);
    return p[0];
}

/* wmemmove into a 16B buffer, guard permits 64. */
E2E_CASE long pos_wmemmove_cap16(unsigned int n, const void *src)
{
    char *p = malloc(16);
    if (n <= 64)
        wmemmove(p, src, n);
    return p[0];
}

/* wmemset into a 16B buffer, guard permits 64. */
E2E_CASE long pos_wmemset_cap16(unsigned int n)
{
    char *p = malloc(16);
    if (n <= 64)
        wmemset(p, 0x41, n);
    return p[0];
}

/* wcsncpy into a 16B buffer, guard permits 64. */
E2E_CASE long pos_wcsncpy_cap16(unsigned int n, const void *src)
{
    char *p = malloc(16);
    if (n <= 64)
        wcsncpy(p, src, n);
    return p[0];
}

/* wcsncat into a 16B buffer, guard permits 64. */
E2E_CASE long pos_wcsncat_cap16(unsigned int n, const void *src)
{
    char *p = malloc(16);
    if (n <= 64)
        wcsncat(p, src, n);
    return p[0];
}
