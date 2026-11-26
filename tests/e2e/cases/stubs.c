/* Local definitions of every sink and allocator the cases call. Backed by a
 * static bump arena so pointers are returned, but nothing here is ever executed
 * — the e2e suite only statically analyses the compiled binary. Defining these
 * locally (rather than importing libc) keeps each call a named direct call in
 * the shared object instead of an anonymous PIC stub. */
#include "sink.h"

static char arena[1 << 20];
static unsigned long arena_pos;

static void *bump(unsigned long n)
{
    void *r = &arena[arena_pos];
    arena_pos += (n + 7UL) & ~7UL;
    if (arena_pos > sizeof(arena))
        arena_pos = 0;
    return r;
}

void *malloc(size_t size)
{
    return bump(size);
}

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

int posix_memalign(void **out, size_t align, size_t size)
{
    (void)align;
    *out = bump(size);
    return 0;
}

void *kmalloc(unsigned long size, int flags)
{
    (void)flags;
    return bump(size);
}

void *kcalloc(unsigned long count, unsigned long size, int flags)
{
    (void)flags;
    return bump(count * size);
}

void *devm_kmalloc(void *dev, unsigned long size, int flags)
{
    (void)dev;
    (void)flags;
    return bump(size);
}

void *devm_kcalloc(void *dev, unsigned long count, unsigned long size, int flags)
{
    (void)dev;
    (void)flags;
    return bump(count * size);
}

int snprintf(char *dst, size_t n, const char *fmt, ...)
{
    (void)fmt;
    if (n)
        dst[0] = 0;
    return 0;
}

char *strncpy(char *dst, const char *src, size_t n)
{
    char *r = dst;
    while (n--)
        *dst++ = *src++;
    return r;
}

long copy_from_user(void *dst, const void *src, unsigned long n)
{
    memcpy(dst, src, n);
    return 0;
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

int sprintf(char *dst, const char *fmt, ...)
{
    return 0;
}

void alloc_buf(void **out, unsigned long size)
{
    *out = bump(size);
}

long copy_to_user(void *dst, const void *src, unsigned long n)
{
    memcpy(dst, src, n);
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

char *stpncpy(char *dst, const char *src, size_t n)
{
    char *r = dst;
    while (n--)
        *dst++ = *src++;
    return r;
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

void *xmalloc(size_t size)
{
    return bump(size);
}

char *gets_s(char *s, size_t n)
{
    (void)n;
    if (s)
        s[0] = 0;
    return s;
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

int system(const char *cmd)
{
    (void)cmd;
    return 0;
}

void *popen(const char *cmd, const char *mode)
{
    (void)cmd;
    (void)mode;
    return (void *)0;
}

int execve(const char *path, char *const argv[], char *const envp[])
{
    (void)path;
    (void)argv;
    (void)envp;
    return 0;
}

void *acme_alloc(unsigned long size)
{
    return bump(size);
}

void *acme_alloc2(unsigned long size, int flags)
{
    (void)flags;
    return bump(size);
}
