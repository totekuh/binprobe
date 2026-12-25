/* Declarations for the sinks and allocators the cases use. All are defined
 * locally in stubs_*.c (not imported from libc), so in the compiled shared
 * object every call resolves to a named local function instead of a PIC/PLT
 * stub that would lose the name. That keeps Ghidra reporting
 * calls[].callee == "memcpy" / "malloc" / ... exactly as for the real driver.
 * The bodies are never executed: the e2e suite only statically analyses the
 * binary.
 *
 * Every name here is a public libc/kernel symbol (or, for alloc_buf, a generic
 * "*alloc*" out-param helper matched by the detector's name heuristic) — nothing
 * is specific to any target driver. */
#ifndef BINPROBE_E2E_SINK_H
#define BINPROBE_E2E_SINK_H

#include <stddef.h>

#define E2E_CASE

/* Bump arena shared by all stub files. Static inline = each TU gets its own
 * copy, which is fine because nothing here is ever executed. */
static char _bump_arena[1 << 20];
static unsigned long _bump_pos;

static inline void *_bump(unsigned long n)
{
    void *r = &_bump_arena[_bump_pos];
    _bump_pos += (n + 7UL) & ~7UL;
    if (_bump_pos > sizeof(_bump_arena))
        _bump_pos = 0;
    return r;
}

void *malloc(size_t size);
void *memcpy(void *dst, const void *src, size_t n);
void *mempcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int posix_memalign(void **out, size_t align, size_t size);

void *kmalloc(unsigned long size, int flags);
void *kcalloc(unsigned long count, unsigned long size, int flags);
void *devm_kmalloc(void *dev, unsigned long size, int flags); /* device at arg0 */
void *devm_kcalloc(void *dev, unsigned long count, unsigned long size, int flags);
long copy_from_user(void *dst, const void *src, unsigned long n);
long __copy_from_user(void *dst, const void *src, unsigned long n);
long copy_to_user(void *dst, const void *src, unsigned long n); /* dst is USER space */
long __copy_to_user(void *dst, const void *src, unsigned long n);
long _copy_to_user(void *dst, const void *src, unsigned long n);
long strncpy_from_user(char *dst, const char *src, unsigned long count);
void alloc_buf(void **out, unsigned long size); /* void-returning out-param allocator */

/* Unknown (non-libc) allocator wrappers: matched only by the generic "alloc"
 * name heuristic, with no known argument order. */
void *acme_alloc(unsigned long size);            /* single size argument */
void *acme_alloc2(unsigned long size, int flags); /* size + flags */

int snprintf(char *dst, size_t n, const char *fmt, ...);
int vsnprintf(char *dst, size_t n, const char *fmt, void *ap);
char *strncpy(char *dst, const char *src, size_t n);
char *stpncpy(char *dst, const char *src, size_t n);
long strscpy(char *dst, const char *src, size_t n);
char *strlcpy(char *dst, const char *src, size_t n);
char *strlcat(char *dst, const char *src, size_t n);

/* NUL-terminated sinks (no length arg — skipped by find_sinks) */
char *strcpy(char *dst, const char *src);
int sprintf(char *dst, const char *fmt, ...);

/* I/O sinks: write into caller buffer */
long read(int fd, void *buf, size_t count);
long recv(int fd, void *buf, size_t len, int flags);
long recvfrom(int fd, void *buf, size_t len, int flags,
              void *addr, void *addrlen);
long pread(int fd, void *buf, size_t count, long offset);
long pread64(int fd, void *buf, size_t count, long offset);
char *fgets(char *buf, int size, void *stream);

/* I/O sinks: read from buffer (OOB read of source) */
long write(int fd, const void *buf, size_t count);
long send(int fd, const void *buf, size_t len, int flags);
long sendto(int fd, const void *buf, size_t len, int flags,
            const void *addr, size_t addrlen);

/* Comparison sinks (read OOB of either buffer) */
int memcmp(const void *s1, const void *s2, size_t n);
int strncmp(const char *s1, const char *s2, size_t n);
int strncasecmp(const char *s1, const char *s2, size_t n);
int bcmp(const void *s1, const void *s2, size_t n);

/* Command execution sinks (CWE-78 provenance) */
int system(const char *cmd);
void *popen(const char *cmd, const char *mode);
int execve(const char *path, char *const argv[], char *const envp[]);

/* Buffered I/O sinks (length = size * count) */
size_t fread(void *buf, size_t size, size_t count, void *stream);
size_t fwrite(const void *buf, size_t size, size_t count, void *stream);

/* Wide-char copy / string sinks */
void *wmemcpy(void *dst, const void *src, size_t n);
void *wmemmove(void *dst, const void *src, size_t n);
void *wmemset(void *dst, int c, size_t n);
void *wcsncpy(void *dst, const void *src, size_t n);
void *wcsncat(void *dst, const void *src, size_t n);

/* Project-specific wrappers (same arg layout as libc) */
void *os_memcpy(void *dst, const void *src, size_t n);  /* wpa_supplicant */
void *os_memmove(void *dst, const void *src, size_t n);
void *os_memset(void *dst, int c, size_t n);
void *zmemcpy(void *dst, const void *src, size_t n);    /* zlib */

/* Userspace allocator wrappers */
void *xmalloc(size_t size);
void *g_malloc(size_t size);
void *reallocarray(void *ptr, size_t count, size_t size);

/* Kernel network allocators (catalog-sourced) */
void *netdev_alloc_skb(void *dev, unsigned long size);
void *sock_kmalloc(void *sk, unsigned long size, int priority);
void *kzalloc_node(unsigned long size, int flags, int node);
void *dma_alloc_coherent(void *dev, unsigned long size, void *dma, int flags);

/* Bounded stdin read */
char *gets_s(char *s, size_t n);

/* FORTIFY_SOURCE __*_chk variants — extra destlen arg appended */
void *__memcpy_chk(void *dst, const void *src, size_t n, size_t dl);
int __snprintf_chk(char *s, size_t n, int flag, size_t sl, const char *fmt, ...);
int __vsnprintf_chk(char *s, size_t n, int flag, size_t sl, const char *fmt, void *ap);
long __read_chk(int fd, void *buf, size_t n, size_t bl);
long __recv_chk(int fd, void *buf, size_t n, size_t bl, int flags);
char *__fgets_chk(char *buf, size_t dl, int n, void *stream);
size_t __fread_chk(void *buf, size_t dl, size_t size, size_t count, void *stream);

/* Dead-store prevention: call after writing to a stack buffer that has no other
 * consumer, so the compiler cannot eliminate the stores. */
void use_buf(const void *buf);

/* A struct whose single pointer field holds an allocated buffer. */
struct Sfm {
    char *buf;
};

#endif
