/* String sink cases: snprintf, strncpy, strscpy, stpncpy, vsnprintf.
 * Each copies into a too-small buffer with a wrong upper-bound guard. */
#include "sink.h"

/* snprintf: the bounding length is arg1 (the size), not arg2 — exercises a
 * non-2 length index. Buffer holds 16, guard permits 64. */
E2E_CASE long pos_snprintf_cap16(unsigned int sz, const char *src)
{
    char *p = malloc(16);
    if (sz <= 64)
        snprintf(p, sz, "%s", src);
    return p[0];
}

/* strncpy into a 16B buffer, guard permits 64. */
E2E_CASE long pos_strncpy_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n <= 64)
        strncpy(p, src, n);
    return p[0];
}

/* strscpy into a 16B buffer, guard permits 64 — a newly covered sink. */
E2E_CASE long pos_strscpy_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n <= 64)
        strscpy(p, src, n);
    return p[0];
}

/* stpncpy into a 16B buffer, guard permits 64. */
E2E_CASE long pos_stpncpy_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n <= 64)
        stpncpy(p, src, n);
    return p[0];
}

/* vsnprintf into a 16B buffer, guard permits 64. */
E2E_CASE long pos_vsnprintf_cap16(unsigned int sz, const char *src)
{
    char *p = malloc(16);
    if (sz <= 64)
        vsnprintf(p, sz, "%s", (void *)0);
    return p[0];
}

/* strlcpy into 16B buffer, guard permits 64. */
E2E_CASE long pos_strlcpy_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n <= 64)
        strlcpy(p, src, n);
    return p[0];
}

/* strlcat into 16B buffer, guard permits 64. */
E2E_CASE long pos_strlcat_cap16(unsigned int n, const char *src)
{
    char *p = malloc(16);
    if (n <= 64)
        strlcat(p, src, n);
    return p[0];
}
