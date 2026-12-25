/* FORTIFY_SOURCE __*_chk sinks, kernel copy variants, and mempcpy. */
#include "sink.h"

E2E_CASE long pos_memcpy_chk_cap16(unsigned int n, const void *src)
{
    char *p = malloc(16);
    if (n <= 64)
        __memcpy_chk(p, src, n, 16);
    return p[0];
}

E2E_CASE long pos_snprintf_chk_cap16(unsigned int n)
{
    char *p = malloc(16);
    if (n <= 64)
        __snprintf_chk(p, n, 0, 16, "hello");
    return p[0];
}

E2E_CASE long pos_fgets_chk_cap16(unsigned int sz)
{
    char *p = malloc(16);
    if (sz <= 64)
        __fgets_chk(p, 16, sz, (void *)0);
    return p[0];
}

E2E_CASE long pos_fread_chk_cap16(unsigned int count)
{
    char *p = malloc(16);
    if (count <= 64)
        __fread_chk(p, 16, 4, count, (void *)0);
    return p[0];
}

E2E_CASE long pos_recv_chk_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        __recv_chk(fd, p, n, 16, 0);
    return p[0];
}

E2E_CASE long pos_copy_from_user_cap32(unsigned int n, const void *src)
{
    char *p = malloc(32);
    if (n <= 64)
        __copy_from_user(p, src, n);
    return p[0];
}

E2E_CASE long pos_mempcpy_cap16(unsigned int n, const void *src)
{
    char *p = malloc(16);
    if (n <= 64)
        mempcpy(p, src, n);
    return p[0];
}

E2E_CASE long neg_memcpy_chk_tight(unsigned int n, const void *src)
{
    char *p = malloc(16);
    if (n <= 16)
        __memcpy_chk(p, src, n, 16);
    return p[0];
}
