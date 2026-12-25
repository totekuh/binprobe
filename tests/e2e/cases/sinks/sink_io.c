/* I/O sink cases: recv, recvfrom, read, pread, fgets (write-into-buffer) and
 * write, send, sendto (read-from-buffer / OOB read). */
#include "sink.h"

/* recv into a 16B buffer, guard permits 64. Network input — attacker controls
 * length, highest-risk I/O sink. */
E2E_CASE long pos_recv_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        recv(fd, p, n, 0);
    return p[0];
}

/* recvfrom into a 16B buffer, guard permits 64. */
E2E_CASE long pos_recvfrom_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        recvfrom(fd, p, n, 0, (void *)0, (void *)0);
    return p[0];
}

/* read into a 32B buffer, guard permits 128. */
E2E_CASE long pos_read_cap32(unsigned int n, int fd)
{
    char *p = malloc(32);
    if (n <= 128)
        read(fd, p, n);
    return p[0];
}

/* pread into a 32B buffer, guard permits 128. */
E2E_CASE long pos_pread_cap32(unsigned int n, int fd)
{
    char *p = malloc(32);
    if (n <= 128)
        pread(fd, p, n, 0);
    return p[0];
}

/* fgets into a 16B buffer, guard permits 64. Length is arg1 (size). */
E2E_CASE long pos_fgets_cap16(unsigned int sz)
{
    char *p = malloc(16);
    if (sz <= 64)
        fgets(p, sz, (void *)0);
    return p[0];
}

/* write from a 16B buffer, guard permits 64. OOB read of source. */
E2E_CASE long pos_write_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        write(fd, p, n);
    return p[0];
}

/* send from a 16B buffer, guard permits 64. */
E2E_CASE long pos_send_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        send(fd, p, n, 0);
    return p[0];
}

/* sendto from a 16B buffer, guard permits 64. */
E2E_CASE long pos_sendto_cap16(unsigned int n, int fd)
{
    char *p = malloc(16);
    if (n <= 64)
        sendto(fd, p, n, 0, (void *)0, 0);
    return p[0];
}

/* pread64 into 32B buffer, guard permits 128. */
E2E_CASE long pos_pread64_cap32(unsigned int n, int fd)
{
    char *p = malloc(32);
    if (n <= 128)
        pread64(fd, p, n, 0);
    return p[0];
}

/* gets_s into a 32B buffer, guard permits 64. Bounded stdin read. */
E2E_CASE long pos_gets_s_cap32(unsigned int n)
{
    char *p = malloc(32);
    if (n <= 64)
        gets_s(p, n);
    return p[0];
}
