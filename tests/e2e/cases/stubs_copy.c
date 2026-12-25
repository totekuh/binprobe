/* Copy, move, and set sinks: libc, kernel, project-specific wrappers. */
#include "sink.h"

void *memcpy(void *dst, const void *src, size_t n)
{
    char *d = dst;
    const char *s = src;
    while (n--)
        *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n)
{
    return memcpy(dst, src, n);
}

void *memset(void *dst, int c, size_t n)
{
    char *d = dst;
    while (n--)
        *d++ = (char)c;
    return dst;
}

char *strncpy(char *dst, const char *src, size_t n)
{
    char *r = dst;
    while (n--)
        *dst++ = *src++;
    return r;
}

char *stpncpy(char *dst, const char *src, size_t n)
{
    char *r = dst;
    while (n--)
        *dst++ = *src++;
    return r;
}

long strscpy(char *dst, const char *src, size_t n)
{
    char *r = dst;
    while (n--)
        *dst++ = *src++;
    return (long)(dst - r);
}

char *strlcpy(char *dst, const char *src, size_t n)
{
    char *r = dst;
    while (n--)
        *dst++ = *src++;
    return r;
}

char *strlcat(char *dst, const char *src, size_t n)
{
    char *r = dst;
    while (n--)
        *dst++ = *src++;
    return r;
}

char *strcpy(char *dst, const char *src)
{
    char *r = dst;
    while ((*dst++ = *src++))
        ;
    return r;
}

long copy_from_user(void *dst, const void *src, unsigned long n)
{
    memcpy(dst, src, n);
    return 0;
}

long copy_to_user(void *dst, const void *src, unsigned long n)
{
    memcpy(dst, src, n);
    return 0;
}

void *os_memcpy(void *dst, const void *src, size_t n)
{
    return memcpy(dst, src, n);
}

void *os_memmove(void *dst, const void *src, size_t n)
{
    return memmove(dst, src, n);
}

void *os_memset(void *dst, int c, size_t n)
{
    return memset(dst, c, n);
}

void *zmemcpy(void *dst, const void *src, size_t n)
{
    return memcpy(dst, src, n);
}

void *mempcpy(void *dst, const void *src, size_t n)
{
    char *d = dst;
    const char *s = src;
    while (n--)
        *d++ = *s++;
    return d;
}

long __copy_from_user(void *dst, const void *src, unsigned long n)
{
    memcpy(dst, src, n);
    return 0;
}

long __copy_to_user(void *dst, const void *src, unsigned long n)
{
    memcpy(dst, src, n);
    return 0;
}

long _copy_to_user(void *dst, const void *src, unsigned long n)
{
    memcpy(dst, src, n);
    return 0;
}

long strncpy_from_user(char *dst, const char *src, unsigned long count)
{
    char *d = dst;
    while (count--)
        *d++ = *src++;
    return (long)(d - dst);
}

void *__memcpy_chk(void *dst, const void *src, size_t n, size_t dl)
{
    (void)dl;
    return memcpy(dst, src, n);
}
