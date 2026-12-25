/* Wide-char copy / string sinks. */
#include "sink.h"

void *wmemcpy(void *dst, const void *src, size_t n)
{
    char *d = dst;
    const char *s = src;
    size_t i;
    for (i = 0; i < n * 4; i++)
        d[i] = s[i];
    return dst;
}

void *wmemmove(void *dst, const void *src, size_t n)
{
    return wmemcpy(dst, src, n);
}

void *wmemset(void *dst, int c, size_t n)
{
    int *d = dst;
    size_t i;
    for (i = 0; i < n; i++)
        d[i] = c;
    return dst;
}

void *wcsncpy(void *dst, const void *src, size_t n)
{
    int *d = dst;
    const int *s = src;
    size_t i;
    for (i = 0; i < n; i++)
        d[i] = s[i];
    return dst;
}

void *wcsncat(void *dst, const void *src, size_t n)
{
    return wcsncpy(dst, src, n);
}
