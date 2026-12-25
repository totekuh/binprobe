/* I/O, format, comparison, and buffered sinks. */
#include "sink.h"

int snprintf(char *dst, size_t n, const char *fmt, ...)
{
    (void)fmt;
    if (n)
        dst[0] = 0;
    return 0;
}

int vsnprintf(char *dst, size_t n, const char *fmt, void *ap)
{
    (void)fmt;
    (void)ap;
    if (n)
        dst[0] = 0;
    return 0;
}

int sprintf(char *dst, const char *fmt, ...)
{
    (void)dst;
    (void)fmt;
    return 0;
}

long read(int fd, void *buf, size_t count)
{
    (void)fd;
    memset(buf, 0, count);
    return (long)count;
}

long recv(int fd, void *buf, size_t len, int flags)
{
    (void)fd;
    (void)flags;
    memset(buf, 0, len);
    return (long)len;
}

long recvfrom(int fd, void *buf, size_t len, int flags,
              void *addr, void *addrlen)
{
    (void)fd;
    (void)flags;
    (void)addr;
    (void)addrlen;
    memset(buf, 0, len);
    return (long)len;
}

long pread(int fd, void *buf, size_t count, long offset)
{
    (void)fd;
    (void)offset;
    memset(buf, 0, count);
    return (long)count;
}

long pread64(int fd, void *buf, size_t count, long offset)
{
    (void)fd;
    (void)offset;
    memset(buf, 0, count);
    return (long)count;
}

char *fgets(char *buf, int size, void *stream)
{
    (void)stream;
    if (size > 0)
        buf[0] = 0;
    return buf;
}

long write(int fd, const void *buf, size_t count)
{
    (void)fd;
    (void)buf;
    return (long)count;
}

long send(int fd, const void *buf, size_t len, int flags)
{
    (void)fd;
    (void)buf;
    (void)flags;
    return (long)len;
}

long sendto(int fd, const void *buf, size_t len, int flags,
            const void *addr, size_t addrlen)
{
    (void)fd;
    (void)buf;
    (void)flags;
    (void)addr;
    (void)addrlen;
    return (long)len;
}

int memcmp(const void *s1, const void *s2, size_t n)
{
    const unsigned char *a = s1, *b = s2;
    size_t i;
    for (i = 0; i < n; i++)
        if (a[i] != b[i])
            return a[i] - b[i];
    return 0;
}

int strncmp(const char *s1, const char *s2, size_t n)
{
    return memcmp(s1, s2, n);
}

int strncasecmp(const char *s1, const char *s2, size_t n)
{
    return memcmp(s1, s2, n);
}

int bcmp(const void *s1, const void *s2, size_t n)
{
    return memcmp(s1, s2, n);
}

size_t fread(void *buf, size_t size, size_t count, void *stream)
{
    (void)stream;
    memset(buf, 0, size * count);
    return count;
}

size_t fwrite(const void *buf, size_t size, size_t count, void *stream)
{
    (void)buf;
    (void)size;
    (void)stream;
    return count;
}

char *gets_s(char *s, size_t n)
{
    (void)n;
    if (s)
        s[0] = 0;
    return s;
}

/* FORTIFY_SOURCE stubs */

int __snprintf_chk(char *s, size_t n, int flag, size_t sl, const char *fmt, ...)
{
    (void)flag;
    (void)sl;
    (void)fmt;
    if (n)
        s[0] = 0;
    return 0;
}

int __vsnprintf_chk(char *s, size_t n, int flag, size_t sl, const char *fmt, void *ap)
{
    (void)flag;
    (void)sl;
    (void)fmt;
    (void)ap;
    if (n)
        s[0] = 0;
    return 0;
}

long __read_chk(int fd, void *buf, size_t n, size_t bl)
{
    (void)fd;
    (void)bl;
    memset(buf, 0, n);
    return (long)n;
}

long __recv_chk(int fd, void *buf, size_t n, size_t bl, int flags)
{
    (void)fd;
    (void)bl;
    (void)flags;
    memset(buf, 0, n);
    return (long)n;
}

char *__fgets_chk(char *buf, size_t dl, int n, void *stream)
{
    (void)dl;
    (void)stream;
    if (n > 0)
        buf[0] = 0;
    return buf;
}

size_t __fread_chk(void *buf, size_t dl, size_t size, size_t count, void *stream)
{
    (void)dl;
    (void)stream;
    memset(buf, 0, size * count);
    return count;
}
